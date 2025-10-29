import os
import bcrypt
from flask import Flask, request, jsonify
from models.user import User
from database import db
from dotenv import load_dotenv
from flask_login import LoginManager, login_user, current_user, logout_user, login_required


load_dotenv()

app = Flask(__name__)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('MYSQL_DATABASE_URI')

login_manager = LoginManager()

db.init_app(app)
login_manager.init_app(app)
# view login
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(user_id)

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if username and password:
        user = User.query.filter_by(username=username).first()
        
        if user and bcrypt.checkpw(str.encode(password), str.encode(user.password)):
            login_user(user)
            return jsonify({'message': 'Login bem-sucedido'})

    return jsonify({'message': 'Credenciais inválidas'}), 400

@app.route('/logout', methods=['GET'])
@login_required
def logout():
    logout_user()
    return jsonify({'message': 'Logout bem-sucedido'})

@app.route('/user', methods=['POST'])
# @login_required
def create_user():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    role = data.get('role')
    print(role)
    if username and password:
        hashed_password = bcrypt.hashpw(str.encode(password), bcrypt.gensalt())
        user = User.query.filter_by(username=current_user.username).first()
        new_user = User(username=username, password=hashed_password, role=role if role is not None else 'user')
        if User.query.filter_by(username=username).first():
            return jsonify({'message': 'Usuário já existe'}), 400
        
        if user:
            if user.role != 'admin':
                return jsonify({'message': 'Apenas administradores podem criar novos usuários'}), 403


        db.session.add(new_user)
        db.session.commit()
        return jsonify({'message': 'Usuário criado com sucesso'})

    return jsonify({'message': 'Dados inválidos'}), 400

@app.route('/user/<int:user_id>', methods=['GET'])
@login_required
def get_user(user_id):
    user = User.query.get(user_id)
    if user:
        return jsonify({'id': user.id, 'username': user.username, 'role': user.role})
    return jsonify({'message': 'Usuário não encontrado'}), 404

@app.route('/user/<int:user_id>', methods=['PUT'])
@login_required
def update_user(user_id):
    data = request.get_json()
    user = User.query.get(user_id)
    if not user:
        return jsonify({'message': 'Usuário não encontrado'}), 404
   
    if user_id != current_user.id:
        return jsonify({'message': 'Permissão negada'}), 403


    password = data.get('password')
    if password:
        hashed_password = bcrypt.hashpw(str.encode(password), bcrypt.gensalt())
        user.password = hashed_password

    db.session.commit()
    return jsonify({'message': f'Senha do Usuário {user.id} atualizada com sucesso'})

@app.route('/user/<int:user_id>', methods=['DELETE'])
@login_required
def delete_user(user_id):
    user = User.query.get(user_id)
    
    if current_user.role != 'admin':
        return jsonify({'message': 'Apenas administradores podem deletar usuários'}), 403
    
    if not user:
        return jsonify({'message': 'Usuário não encontrado'}), 404

    if user.id == current_user.id:
        return jsonify({'message': 'Usuário não pode deletar a si mesmo'}), 403

    db.session.delete(user)
    db.session.commit()
    return jsonify({'message': f'Usuário {user.id} deletado com sucesso'})

@app.route('/hello-world', methods=['GET'])
def hello_world():
    return 'Hello, World!'

if __name__ == '__main__':
    app.run(debug=True)