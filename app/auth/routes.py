from flask import render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, current_user, login_required
from app import db, limiter
from app.auth import bp
from app.forms import LoginForm, RegistrationForm
from app.models import User, SecurityLog
from urllib.parse import urlparse
from datetime import datetime
import pyotp
from flask_mail import Message
from app import mail
import random
import string

# Store OTP temporarily (use Redis in production)
otp_storage = {}

@bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")   # rate limiting
def login():
    if current_user.is_authenticated:
        return redirect(url_for('user.dashboard'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user is None or not user.check_password(form.password.data):
            flash('Invalid username or password')
            # Log failed attempt
            log = SecurityLog(event_type='failed_login', description=f'Failed login for {form.username.data}', ip_address=request.remote_addr)
            db.session.add(log)
            db.session.commit()
            return redirect(url_for('auth.login'))
        if not user.is_active:
            flash('This account is disabled.')
            return redirect(url_for('auth.login'))
        # If MFA enabled, send OTP
        if user.mfa_secret:   # we can store TOTP secret or simply use email OTP
            otp = ''.join(random.choices(string.digits, k=6))
            otp_storage[user.id] = otp
            # send email
            msg = Message('Your OTP Code', recipients=[user.email])
            msg.body = f'Your OTP is: {otp}'
            mail.send(msg)
            # redirect to OTP verification page
            return redirect(url_for('auth.verify_otp', user_id=user.id))
        # No MFA, just log in
        login_user(user, remember=form.remember_me.data)
        user.last_login = datetime.utcnow()
        db.session.commit()
        next_page = request.args.get('next')
        if not next_page or urlparse(next_page).netloc != '':
            next_page = url_for('user.dashboard')
        return redirect(next_page)
    return render_template('auth/login.html', form=form)

@bp.route('/verify_otp/<int:user_id>', methods=['GET', 'POST'])
def verify_otp(user_id):
    user = User.query.get_or_404(user_id)
    if request.method == 'POST':
        otp = request.form.get('otp')
        if otp_storage.get(user.id) == otp:
            login_user(user)
            user.last_login = datetime.utcnow()
            db.session.commit()
            # clear OTP
            otp_storage.pop(user.id, None)
            return redirect(url_for('user.dashboard'))
        else:
            flash('Invalid OTP')
    return render_template('auth/verify_otp.html', user=user)

@bp.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))

@bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('user.dashboard'))
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Congratulations, you are now registered!')
        return redirect(url_for('auth.login'))
    return render_template('auth/register.html', form=form)