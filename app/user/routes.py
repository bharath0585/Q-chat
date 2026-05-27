import os
import json
import base64
import io
from Crypto.Cipher import AES
from flask import render_template, redirect, url_for, flash, request, session as flask_session, send_file
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from app import db
from app.user import bp
from app.qkd import BBSY
from app.crypto.aes_gcm import AESGCM
from app.models import User, QKDSession, Message, SecurityLog, FileStorage
from config import Config
from datetime import datetime

@bp.route('/dashboard')
@login_required
def dashboard():
    # Show user stats
    sessions = QKDSession.query.filter_by(user_id=current_user.id).order_by(QKDSession.timestamp.desc()).limit(5).all()
    messages = Message.query.filter_by(recipient_id=current_user.id).order_by(Message.timestamp.desc()).limit(5).all()
    # Pre-serialize chart data (SQLAlchemy objects aren't JSON serializable)
    chart_data = [{'timestamp': s.timestamp.isoformat(), 'error_rate': s.error_rate} for s in sessions]
    return render_template('user/dashboard.html', sessions=sessions, messages=messages, chart_data=chart_data)

@bp.route('/qkd/initiate', methods=['GET', 'POST'])
@login_required
def initiate_qkd():
    if request.method == 'POST':
        # For demo, we'll run simulation with default parameters
        n = int(request.form.get('bit_length', 256))
        threshold = float(request.form.get('threshold', 0.11))

        # Run BBSY QKD Protocol
        key_hex, error_rate, abort = BBSY.run_protocol(n=n, error_threshold=threshold)

        # Store session in DB
        qkd_session = QKDSession(
            user_id=current_user.id,
            # In real app, we'd store more details; for now we just note outcome
            error_rate=error_rate,
            success=not abort,
            timestamp=datetime.utcnow()
        )
        db.session.add(qkd_session)
        db.session.commit()

        if abort:
            flash(f'QKD aborted due to high error rate: {error_rate:.2f} (possible eavesdropping)')
            # Log security event
            log = SecurityLog(event_type='qkd_abort', description=f'QKD aborted for user {current_user.id}, error {error_rate}', ip_address=request.remote_addr, user_id=current_user.id)
            db.session.add(log)
            db.session.commit()
            return redirect(url_for('user.dashboard'))
        else:
            # Store key in flask session (temporary, destroyed after logout)
            flask_session['qkd_key'] = key_hex
            flask_session['qkd_session_id'] = qkd_session.id
            flash(f'QKD successful! Key established. Error rate: {error_rate:.2f}')
            return redirect(url_for('user.send_message'))
    return render_template('user/initiate_qkd.html')

@bp.route('/send_message', methods=['GET', 'POST'])
@login_required
def send_message():
    if 'qkd_key' not in flask_session:
        flash('You must establish a QKD session first.')
        return redirect(url_for('user.initiate_qkd'))

    if request.method == 'POST':
        recipient_username = request.form.get('recipient')
        plaintext = request.form.get('message')
        recipient = User.query.filter_by(username=recipient_username).first()
        if not recipient:
            flash('Recipient not found.')
            return redirect(url_for('user.send_message'))

        # Encrypt
        key = flask_session['qkd_key']
        ciphertext_b64, nonce_b64, tag_b64 = AESGCM.encrypt(key, plaintext)

        # Save message
        msg = Message(
            sender_id=current_user.id,
            recipient_id=recipient.id,
            ciphertext=ciphertext_b64,
            nonce=nonce_b64,
            tag=tag_b64,
            qkd_session_id=flask_session.get('qkd_session_id'),
            timestamp=datetime.utcnow()
        )
        db.session.add(msg)
        db.session.commit()
        flash('Message sent securely.')
        return redirect(url_for('user.dashboard'))

    # GET: show form with list of users
    users = User.query.filter(User.id != current_user.id).all()
    return render_template('user/send_message.html', users=users)

@bp.route('/inbox')
@login_required
def inbox():
    messages = Message.query.filter_by(recipient_id=current_user.id).order_by(Message.timestamp.desc()).all()
    return render_template('user/inbox.html', messages=messages)

@bp.route('/read_message/<int:msg_id>')
@login_required
def read_message(msg_id):
    msg = Message.query.get_or_404(msg_id)
    if msg.recipient_id != current_user.id:
        flash('Unauthorized')
        return redirect(url_for('user.inbox'))

    # We need the key that was used. In a real system, keys are not stored permanently.
    # For demo, we assume the session key is still in flask_session if the session is active.
    # Better approach: store key temporarily in a secure cache with expiration.
    # Here we'll just simulate: we'll ask user to re-establish QKD if key not present.
    if 'qkd_key' not in flask_session:
        flash('No active QKD session. Please initiate a new QKD session to read messages.')
        return redirect(url_for('user.initiate_qkd'))

    key = flask_session['qkd_key']
    try:
        plaintext = AESGCM.decrypt(key, msg.ciphertext, msg.nonce, msg.tag)
    except Exception as e:
        flash('Decryption failed. Key may have changed or message corrupted.')
        # Log potential attack
        log = SecurityLog(event_type='decrypt_fail', description=f'Decryption failed for msg {msg_id}', ip_address=request.remote_addr, user_id=current_user.id)
        db.session.add(log)
        db.session.commit()
        return redirect(url_for('user.inbox'))

    return render_template('user/read_message.html', message=msg, plaintext=plaintext)



@bp.route('/upload_file', methods=['GET', 'POST'])
@login_required
def upload_file():
    if 'qkd_key' not in flask_session:
        flash('You must establish a QKD session first.')
        return redirect(url_for('user.initiate_qkd'))

    if request.method == 'POST':
        recipient_username = request.form.get('recipient')
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.')
            return redirect(request.url)
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            # Save temporarily before encryption
            temp_path = os.path.join(Config.UPLOAD_FOLDER, 'temp_' + filename)
            file.save(temp_path)

            # Read file content
            with open(temp_path, 'rb') as f:
                file_data = f.read()

            # Encrypt file data
            key = flask_session['qkd_key']
            # We'll use same AES-GCM but on bytes
            # Convert key to bytes
            key_bytes = bytes.fromhex(key) if len(key) == 64 else key.encode()[:32]
            if len(key_bytes) < 32:
                key_bytes = key_bytes.ljust(32, b'\0')[:32]
            cipher = AES.new(key_bytes, AES.MODE_GCM)
            ciphertext, tag = cipher.encrypt_and_digest(file_data)
            nonce = cipher.nonce

            # Save encrypted file to disk
            encrypted_filename = filename + '.enc'
            encrypted_path = os.path.join(Config.UPLOAD_FOLDER, encrypted_filename)
            with open(encrypted_path, 'wb') as f:
                f.write(ciphertext)

            # Remove temp file
            os.remove(temp_path)

            # Store metadata in DB
            recipient = User.query.filter_by(username=recipient_username).first()
            file_storage = FileStorage(
                filename=filename,
                filepath=encrypted_path,
                sender_id=current_user.id,
                recipient_id=recipient.id,
                nonce=base64.b64encode(nonce).decode('utf-8'),
                tag=base64.b64encode(tag).decode('utf-8'),
                size=len(file_data)
            )
            db.session.add(file_storage)
            db.session.commit()

            flash('File uploaded and encrypted successfully.')
            return redirect(url_for('user.dashboard'))
        else:
            flash('File type not allowed.')
    # GET: show form
    users = User.query.filter(User.id != current_user.id).all()
    return render_template('user/upload_file.html', users=users)

def allowed_file(filename):
    ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif'}
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@bp.route('/download_file/<int:file_id>')
@login_required
def download_file(file_id):
    file_storage = FileStorage.query.get_or_404(file_id)
    if file_storage.recipient_id != current_user.id:
        flash('Unauthorized')
        return redirect(url_for('user.dashboard'))

    if 'qkd_key' not in flask_session:
        flash('No active QKD session. Please initiate a new QKD session to download files.')
        return redirect(url_for('user.initiate_qkd'))

    # Decrypt
    key = flask_session['qkd_key']
    key_bytes = bytes.fromhex(key) if len(key) == 64 else key.encode()[:32]
    if len(key_bytes) < 32:
        key_bytes = key_bytes.ljust(32, b'\0')[:32]
    with open(file_storage.filepath, 'rb') as f:
        ciphertext = f.read()
    nonce = base64.b64decode(file_storage.nonce)
    tag = base64.b64decode(file_storage.tag)
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except:
        flash('Decryption failed. File may be corrupted or key incorrect.')
        return redirect(url_for('user.dashboard'))

    # Send file to user
    return send_file(
        io.BytesIO(plaintext),
        download_name=file_storage.filename,
        as_attachment=True
    )