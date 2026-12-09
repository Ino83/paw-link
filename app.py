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

import json
import os
import secrets
from datetime import datetime
from flask import Flask, abort, render_template, redirect, url_for, flash, session, request

app = Flask(__name__)
app.secret_key = 'pawlink-secret-key-change-in-production'

# Путь к файлу пользователей
USERS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'users.json')


def load_users():
    """Загружает список пользователей из JSON-файла."""
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE, 'r', encoding='utf-8') as f:
        content = f.read().strip()
        if not content:
            return []
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return []


def save_users(users):
    """Сохраняет список пользователей в JSON-файл."""
    with open(USERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(users, f, ensure_ascii=False, indent=2)


def find_user(login=None, email=None):
    """Находит пользователя по логину или email."""
    users = load_users()
    for user in users:
        if (login and user.get('login') == login) or \
           (email and user.get('email') == email):
            return user
    return None


def is_admin():
    """Проверяет, что вошедший пользователь — существующий администратор."""
    return session.get('user') == 'admin' and find_user(login='admin') is not None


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
    existing = find_user(login=login, email=email)
    if existing:
        if existing.get('login') == login:
            flash('Этот логин уже занят!', 'error')
        if existing.get('email') == email:
            flash('Этот email уже используется!', 'error')
        return redirect(url_for('auth'))

    # Создание пользователя
    users = load_users()
    user = {
        'login': login,
        'email': email,
        'password': password,  # TODO: В продакшене хешировать пароли!
        'created_at': datetime.now().strftime('%d.%m.%Y %H:%M')
    }
    users.append(user)
    save_users(users)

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

    user = find_user(login=login)
    if user and user.get('password') == password:
        session['user'] = user['login']
        session['email'] = user['email']
        flash(f'Добро пожаловать, {user["login"]}!', 'success')
        if user['login'] == 'admin':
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
    return render_template('admin.html', users=load_users(), csrf_token=csrf_token)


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

    users = load_users()
    remaining_users = [user for user in users if user.get('login') != login_to_delete]
    if len(remaining_users) == len(users):
        flash('Пользователь не найден.', 'error')
        return redirect(url_for('admin'))

    save_users(remaining_users)
    flash(f'Пользователь {login_to_delete} удалён.', 'success')
    return redirect(url_for('admin'))


@app.route('/logout')
def logout():
    """Выход из системы."""
    session.clear()
    flash('Вы вышли из системы.', 'success')
    return redirect(url_for('index'))


if __name__ == '__main__':
    # Создаём users.json, если его нет
    if not os.path.exists(USERS_FILE):
        save_users([])

    print("\n" + "=" * 60)
    print("  PAW-Link запущен!")
    print("  Откройте: http://127.0.0.1:5000")
    print("  Для остановки нажмите Ctrl+C")
    print("=" * 60 + "\n")

    app.run(debug=True, host='127.0.0.1', port=5000)
