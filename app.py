"""
PAW-Link — Flask сервер

Как запустить проект:
=====================
1. Убедитесь, что у вас установлен Python 3.8+
2. Установите Flask:
   pip install flask
3. Запустите сервер:
   python app.py
4. Откройте в браузере:
   http://127.0.0.1:5000
"""

import os
import secrets
from datetime import datetime
from flask import Flask, abort, render_template, redirect, url_for, flash, session, request
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv
from werkzeug.security import check_password_hash, generate_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(APP_DIR, '.env'))
load_dotenv(os.path.join(APP_DIR, '.env.local'))

app = Flask(__name__)
app.secret_key = 'pawlink-secret-key-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
if not app.config['SQLALCHEMY_DATABASE_URI']:
    raise RuntimeError('DATABASE_URL is not set in the environment or .env file.')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)


class User(db.Model):
    """Пользователь приложения."""

    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.now)


def is_admin():
    """Проверяет, что вошедший пользователь — существующий администратор."""
    return session.get('user') == 'admin' and User.query.filter_by(login='admin').first() is not None


def check_ownership(owner_login):
    """Скрывает ресурс от пользователей, которые не являются его владельцем или администратором."""
    if session.get('user') != owner_login and not is_admin():
        abort(404)


# ==================== МАРШРУТЫ ====================


@app.route('/')
def index():
    """Главная страница."""
    return render_template('index.html')


@app.route('/auth')
def auth():
    """Страница входа и регистрации."""
    return render_template('auth.html')


@app.route('/register', methods=['POST'])
def register():
    """Обработка регистрации нового пользователя."""
    login = request.form.get('login', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()

    # Валидация
    if not login or not email or not password:
        flash('Заполните все поля!', 'error')
        return redirect(url_for('auth'))

    if len(login) < 3:
        flash('Логин должен содержать минимум 3 символа!', 'error')
        return redirect(url_for('auth'))

    if login.casefold() == 'admin':
        flash('Логин admin зарезервирован.', 'error')
        return redirect(url_for('auth'))

    if len(password) < 4:
        flash('Пароль должен содержать минимум 4 символа!', 'error')
        return redirect(url_for('auth'))

    # Проверка на дубликаты
    existing_login = User.query.filter_by(login=login).first()
    existing_email = User.query.filter_by(email=email).first()
    if existing_login or existing_email:
        if existing_login:
            flash('Этот логин уже занят!', 'error')
        if existing_email:
            flash('Этот email уже используется!', 'error')
        return redirect(url_for('auth'))

    user = User(
        login=login,
        email=email,
        password=generate_password_hash(password, method='pbkdf2:sha256'),
    )
    db.session.add(user)
    db.session.commit()

    flash('Вы успешно зарегистрированы! Теперь войдите в систему.', 'success')
    return redirect(url_for('auth'))


@app.route('/login', methods=['POST'])
def login():
    """Обработка входа пользователя."""
    login = request.form.get('login', '').strip()
    password = request.form.get('password', '').strip()

    if not login or not password:
        flash('Заполните все поля!', 'error')
        return redirect(url_for('auth'))

    user = User.query.filter_by(login=login).first()
    if user and check_password_hash(user.password, password):
        session['user'] = user.login
        session['email'] = user.email
        flash(f'Добро пожаловать, {user.login}!', 'success')
        if user.login == 'admin':
            return redirect(url_for('admin'))
        return redirect(url_for('profile'))
    else:
        flash('Неверный логин или пароль!', 'error')
        return redirect(url_for('auth'))


@app.route('/profile')
def profile():
    """Личный кабинет (только для авторизованных)."""
    if not session.get('user'):
        flash('Пожалуйста, войдите в систему!', 'warning')
        return redirect(url_for('auth'))

    user_login = session['user']
    check_ownership(user_login)
    user_email = session.get('email', '')
    return render_template('profile.html', login=user_login, email=user_email)


@app.route('/admin')
def admin():
    """Панель администратора со списком зарегистрированных пользователей."""
    if not is_admin():
        abort(404)

    csrf_token = session.setdefault('admin_csrf_token', secrets.token_urlsafe(32))
    return render_template('admin.html', users=User.query.all(), csrf_token=csrf_token)


@app.route('/admin/delete', methods=['POST'])
def delete_user():
    """Удаляет пользователя по запросу администратора."""
    if not is_admin():
        abort(404)

    submitted_token = request.form.get('csrf_token', '')
    session_token = session.get('admin_csrf_token', '')
    if not session_token or not secrets.compare_digest(submitted_token, session_token):
        flash('Не удалось подтвердить запрос. Обновите страницу и попробуйте снова.', 'error')
        return redirect(url_for('admin'))

    login_to_delete = request.form.get('login', '').strip()
    if not login_to_delete:
        flash('Не указан пользователь для удаления.', 'error')
        return redirect(url_for('admin'))

    if login_to_delete == 'admin':
        flash('Нельзя удалить учетную запись администратора.', 'error')
        return redirect(url_for('admin'))

    user = User.query.filter_by(login=login_to_delete).first()
    if user is None:
        flash('Пользователь не найден.', 'error')
        return redirect(url_for('admin'))

    db.session.delete(user)
    db.session.commit()
    flash(f'Пользователь {login_to_delete} удалён.', 'success')
    return redirect(url_for('admin'))


@app.route('/logout')
def logout():
    """Выход из системы."""
    session.clear()
    flash('Вы вышли из системы.', 'success')
    return redirect(url_for('index'))


with app.app_context():
    db.create_all()

    admin_email = os.getenv('ADMIN_EMAIL')
    admin_password = os.getenv('ADMIN_PASSWORD')
    if bool(admin_email) != bool(admin_password):
        raise RuntimeError('Set both ADMIN_EMAIL and ADMIN_PASSWORD to create the initial admin account.')
    if admin_password and len(admin_password) < 12:
        raise RuntimeError('ADMIN_PASSWORD must be at least 12 characters long.')
    if admin_email and admin_password and User.query.filter_by(login='admin').first() is None:
        db.session.add(User(
            login='admin',
            email=admin_email,
            password=generate_password_hash(admin_password, method='pbkdf2:sha256'),
        ))
        db.session.commit()

if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  PAW-Link запущен!")
    print("  Откройте: http://127.0.0.1:5000")
    print("  Для остановки нажмите Ctrl+C")
    print("=" * 60 + "\n")

    app.run(debug=True, host='127.0.0.1', port=5000)
