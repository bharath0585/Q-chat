from flask import render_template, redirect, url_for, flash, request, jsonify
from flask_login import login_required, current_user
from app import db
from app.admin import bp
from app.admin.decorators import admin_required
from app.models import User, QKDSession, Message, FileStorage, SecurityLog, AdminSettings
from datetime import datetime, timedelta
import csv
from io import StringIO
from flask import make_response

@bp.route('/dashboard')
@login_required
@admin_required
def dashboard():
    # Overview statistics
    total_users = User.query.count()
    total_messages = Message.query.count()
    total_files = FileStorage.query.count()
    qkd_success = QKDSession.query.filter_by(success=True).count()
    qkd_total = QKDSession.query.count()
    success_rate = (qkd_success / qkd_total * 100) if qkd_total > 0 else 0
    recent_logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(10).all()

    # For error rate graph, we can pass data as JSON
    sessions = QKDSession.query.filter(QKDSession.timestamp > datetime.utcnow() - timedelta(days=7)).all()
    dates = [s.timestamp.strftime('%Y-%m-%d') for s in sessions]
    errors = [s.error_rate for s in sessions]

    return render_template('admin/dashboard.html',
                           total_users=total_users,
                           total_messages=total_messages,
                           total_files=total_files,
                           success_rate=success_rate,
                           recent_logs=recent_logs,
                           dates=dates,
                           errors=errors)

@bp.route('/users')
@login_required
@admin_required
def manage_users():
    users = User.query.all()
    return render_template('admin/users.html', users=users)

@bp.route('/users/toggle/<int:user_id>')
@login_required
@admin_required
def toggle_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_active = not user.is_active
    db.session.commit()
    flash(f'User {user.username} active status changed to {user.is_active}')
    return redirect(url_for('admin.manage_users'))

@bp.route('/users/delete/<int:user_id>')
@login_required
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash('Cannot delete yourself')
        return redirect(url_for('admin.manage_users'))
    db.session.delete(user)
    db.session.commit()
    flash(f'User {user.username} deleted')
    return redirect(url_for('admin.manage_users'))

@bp.route('/qkd_sessions')
@login_required
@admin_required
def qkd_sessions():
    sessions = QKDSession.query.order_by(QKDSession.timestamp.desc()).all()
    return render_template('admin/qkd_sessions.html', sessions=sessions)

@bp.route('/security_logs')
@login_required
@admin_required
def security_logs():
    logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).all()
    return render_template('admin/security_logs.html', logs=logs)

@bp.route('/settings', methods=['GET', 'POST'])
@login_required
@admin_required
def settings():
    if request.method == 'POST':
        # Update settings
        for key, value in request.form.items():
            if key.startswith('setting_'):
                setting_key = key[8:]
                setting = AdminSettings.query.filter_by(key=setting_key).first()
                if setting:
                    setting.value = value
                else:
                    db.session.add(AdminSettings(key=setting_key, value=value))
        db.session.commit()
        flash('Settings updated')
        return redirect(url_for('admin.settings'))

    # GET: display current settings
    settings = AdminSettings.query.all()
    # Provide defaults if not present
    default_settings = {
        'aes_key_size': '256',
        'qkd_bit_length': '256',
        'error_threshold': '0.11',
        'session_timeout': '30',
        'mfa_enabled': 'true'
    }
    for key, default in default_settings.items():
        if not any(s.key == key for s in settings):
            settings.append(AdminSettings(key=key, value=default, description=''))
    return render_template('admin/settings.html', settings=settings)

@bp.route('/export_logs')
@login_required
@admin_required
def export_logs():
    logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).all()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Event Type', 'Description', 'IP', 'User ID', 'Timestamp'])
    for log in logs:
        cw.writerow([log.id, log.event_type, log.description, log.ip_address, log.user_id, log.timestamp])
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=security_logs.csv"
    output.headers["Content-type"] = "text/csv"
    return output

# Simple intrusion detection: monitor failed logins and error rate spikes
@bp.route('/intrusion_alerts')
@login_required
@admin_required
def intrusion_alerts():
    # Check for many failed logins in last hour
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    failed_logins = SecurityLog.query.filter_by(event_type='failed_login').filter(SecurityLog.timestamp > one_hour_ago).count()
    alerts = []
    if failed_logins > 10:
        alerts.append(f'High number of failed logins ({failed_logins}) in last hour.')

    # Check for QKD aborts due to high error rate
    recent_aborts = SecurityLog.query.filter_by(event_type='qkd_abort').filter(SecurityLog.timestamp > one_hour_ago).count()
    if recent_aborts > 5:
        alerts.append(f'High number of QKD aborts ({recent_aborts}) in last hour.')

    return jsonify({'alerts': alerts})

@bp.route('/users/<int:user_id>')
@login_required
@admin_required
def user_detail(user_id):
    user = User.query.get_or_404(user_id)
    sessions = QKDSession.query.filter_by(user_id=user_id).order_by(QKDSession.timestamp.desc()).all()
    sent_messages = Message.query.filter_by(sender_id=user_id).order_by(Message.timestamp.desc()).all()
    received_messages = Message.query.filter_by(recipient_id=user_id).order_by(Message.timestamp.desc()).all()
    logs = SecurityLog.query.filter_by(user_id=user_id).order_by(SecurityLog.timestamp.desc()).all()
    return render_template('admin/user_detail.html',
                           user=user,
                           sessions=sessions,
                           sent_messages=sent_messages,
                           received_messages=received_messages,
                           logs=logs)