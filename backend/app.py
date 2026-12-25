from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import timedelta
import os
from urllib.parse import urlsplit
from analyzer import analyze_url, analyze_email
from models import db, User, ScanResult
import cv2
import numpy as np
from gmail_scanner import scan_inbox
from sqlalchemy import text

app = Flask(__name__)

# Configuration
is_production = os.getenv('APP_ENV') == 'production'
cors_origins = os.getenv('CORS_ORIGINS')
if cors_origins:
    cors_origins = [
        origin.strip().rstrip('/') if '://' in origin else f'https://{origin.strip()}'
        for origin in cors_origins.split(',')
        if origin.strip()
    ]
else:
    if is_production:
        raise RuntimeError('CORS_ORIGINS must be configured in production.')
    cors_origins = '*'
if is_production:
    parsed_origins = [urlsplit(origin) for origin in cors_origins]
    if not parsed_origins or any(
        origin.scheme not in ('https', 'chrome-extension')
        or not origin.netloc
        or '*' in origin.netloc
        or origin.username
        or origin.password
        or origin.path
        or origin.query
        or origin.fragment
        for origin in parsed_origins
    ):
        raise RuntimeError(
            'CORS_ORIGINS must contain exact HTTPS or browser-extension origins in production.'
        )
CORS(app, resources={r"/api/*": {"origins": cors_origins}})

database_url = os.getenv('DATABASE_URL', 'sqlite:///phishguard.db')
if database_url.startswith('postgres://'):
    database_url = database_url.replace('postgres://', 'postgresql+psycopg://', 1)
elif database_url.startswith('postgresql://'):
    database_url = database_url.replace('postgresql://', 'postgresql+psycopg://', 1)

secret_key = os.getenv('SECRET_KEY')
jwt_secret_key = os.getenv('JWT_SECRET_KEY')
if is_production:
    if not secret_key or not jwt_secret_key:
        raise RuntimeError('SECRET_KEY and JWT_SECRET_KEY must be configured in production.')
    placeholder_secrets = {
        'local-development-only',
        'phishguard-secret-key-2024',
        'jwt-secret-phishguard',
        'change-me',
        'secret',
    }
    normalized_secret_key = secret_key.strip().lower()
    normalized_jwt_secret_key = jwt_secret_key.strip().lower()
    if (
        normalized_secret_key in placeholder_secrets
        or len(secret_key.strip()) < 32
    ):
        raise RuntimeError(
            'SECRET_KEY must be at least 32 characters and must not use a placeholder value.'
        )
    if (
        normalized_jwt_secret_key in placeholder_secrets
        or len(jwt_secret_key.strip()) < 32
    ):
        raise RuntimeError(
            'JWT_SECRET_KEY must be at least 32 characters and must not use a placeholder value.'
        )
    if secret_key.strip() == jwt_secret_key.strip():
        raise RuntimeError(
            'SECRET_KEY and JWT_SECRET_KEY must have different values.'
        )
    if not database_url.startswith(('postgres://', 'postgresql://', 'postgresql+psycopg://')):
        raise RuntimeError('DATABASE_URL must use PostgreSQL in production.')

app.config['SECRET_KEY'] = secret_key or 'local-development-only'
app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
if database_url.startswith(('postgres://', 'postgresql://', 'postgresql+psycopg://')):
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}
app.config['JWT_SECRET_KEY'] = jwt_secret_key or 'local-development-only'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)

db.init_app(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)

with app.app_context():
    db.create_all()

# ─── AUTH ROUTES ────────────────────────────────────────────────────────────

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    name = data.get('name', '').strip()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    if not name or not email or not password:
        return jsonify({'error': 'All fields are required'}), 400
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Email already registered'}), 409

    hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
    user = User(name=name, email=email, password=hashed_pw)
    db.session.add(user)
    db.session.commit()

    token = create_access_token(identity=str(user.id))
    return jsonify({'token': token, 'user': user.to_dict()}), 201


@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    user = User.query.filter_by(email=email).first()
    if not user or not bcrypt.check_password_hash(user.password, password):
        return jsonify({'error': 'Invalid credentials'}), 401

    token = create_access_token(identity=str(user.id))
    return jsonify({'token': token, 'user': user.to_dict()}), 200


@app.route('/api/me', methods=['GET'])
@jwt_required()
def get_me():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify(user.to_dict())


# ─── SCAN ROUTES ────────────────────────────────────────────────────────────

@app.route('/api/scan/url', methods=['POST'])
@jwt_required()
def scan_url():
    user_id = int(get_jwt_identity())
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'URL is required'}), 400

    result = analyze_url(url)

    scan = ScanResult(
        user_id=user_id,
        scan_type='url',
        input_value=url,
        risk_score=result['risk_score'],
        verdict=result['verdict'],
        indicators=str(result['indicators']),
        description=result['description']
    )
    db.session.add(scan)
    db.session.commit()

    return jsonify({**result, 'scan_id': scan.id})


@app.route('/api/scan/email', methods=['POST'])
@jwt_required()
def scan_email():
    user_id = int(get_jwt_identity())
    data = request.get_json()
    content = data.get('content', '').strip()

    if not content:
        return jsonify({'error': 'Email content is required'}), 400

    result = analyze_email(content)

    scan = ScanResult(
        user_id=user_id,
        scan_type='email',
        input_value=content[:200],
        risk_score=result['risk_score'],
        verdict=result['verdict'],
        indicators=str(result['indicators']),
        description=result['description']
    )
    db.session.add(scan)
    db.session.commit()

    return jsonify({**result, 'scan_id': scan.id})


@app.route('/api/dashboard', methods=['GET'])
@jwt_required()
def dashboard():
    user_id = int(get_jwt_identity())
    scans = ScanResult.query.filter_by(user_id=user_id).order_by(ScanResult.created_at.desc()).all()

    total = len(scans)
    phishing = sum(1 for s in scans if s.verdict == 'PHISHING')
    safe = sum(1 for s in scans if s.verdict == 'SAFE')
    suspicious = sum(1 for s in scans if s.verdict == 'SUSPICIOUS')

    # Last 7 days activity
    from datetime import datetime, timedelta
    now = datetime.utcnow()
    activity = {}
    for i in range(7):
        day = (now - timedelta(days=i)).strftime('%b %d')
        activity[day] = {'phishing': 0, 'safe': 0, 'suspicious': 0}
    for s in scans:
        day = s.created_at.strftime('%b %d')
        if day in activity:
            activity[day][s.verdict.lower()] = activity[day].get(s.verdict.lower(), 0) + 1
    return jsonify({
        'stats': {
            'total_scans': total,
            'phishing_detected': phishing,
            'safe_scans': safe,
            'suspicious_scans': suspicious,
            'threat_rate': round((phishing / total * 100), 1) if total > 0 else 0,
            'avg_risk': round(sum(s.risk_score for s in scans) / total, 1) if total > 0 else 0
        },
        'recent_scans': [s.to_dict() for s in scans[:10]],
        'activity': activity,
        'risk_distribution': {
            'PHISHING': phishing,
            'SUSPICIOUS': suspicious,
            'SAFE': safe
        }
    })

@app.route('/api/history', methods=['GET'])
@jwt_required()
def history():
    user_id = int(get_jwt_identity())
    scans = ScanResult.query.filter_by(user_id=user_id).order_by(ScanResult.created_at.desc()).all()
    return jsonify([s.to_dict() for s in scans])


@app.route('/api/health', methods=['GET'])
def health():
    try:
        db.session.execute(text('SELECT 1'))
        return jsonify({'status': 'ok', 'service': 'PhishGuard API'})
    except Exception:
        app.logger.exception('Database health check failed')
        return jsonify({'status': 'error', 'service': 'PhishGuard API'}), 503

@app.route('/api/extension/scan', methods=['POST'])
def extension_scan():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({
            'error': 'URL is required'
        }), 400

    result = analyze_url(url)

    return jsonify({
        'verdict': result.get('verdict', 'UNKNOWN'),
        'confidence': result.get('risk_score', 0),
        'description': result.get('description', ''),
        'indicators': result.get('indicators', [])
    }), 200


@app.route('/api/scan/qr', methods=['POST'])
def scan_qr():
    if 'image' not in request.files:
        return jsonify({'error': 'No image uploaded'}), 400

    file = request.files['image']

    try:
        file_bytes = np.frombuffer(file.read(), np.uint8)
        img = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)

        detector = cv2.QRCodeDetector()
        qr_data, bbox, _ = detector.detectAndDecode(img)

        if not qr_data:
            return jsonify({'error': 'No QR code found'}), 400

        result = analyze_url(qr_data)

        return jsonify({
            'decoded_url': qr_data,
            'verdict': result.get('verdict'),
            'confidence': result.get('risk_score'),
            'description': result.get('description'),
            'indicators': result.get('indicators', [])
        }), 200

    except Exception:
        app.logger.exception('QR scan failed')
        return jsonify({'error': 'QR scan could not be completed'}), 500

@app.route('/api/scan/gmail', methods=['GET'])
@jwt_required()
def scan_gmail():
    gmail_user = os.getenv('GMAIL_USER')
    gmail_app_password = os.getenv('GMAIL_APP_PASSWORD')
    if not gmail_user or not gmail_app_password:
        return jsonify({
            'error': 'Gmail scanning is not configured. Set GMAIL_USER and GMAIL_APP_PASSWORD.'
        }), 503
    try:
        data = scan_inbox(10)
        return jsonify(data)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 503
    except Exception:
        app.logger.exception('Gmail scan failed')
        return jsonify({"error": "Gmail scan could not be completed"}), 500

if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=int(os.getenv('PORT', 5000)),
        debug=os.getenv('FLASK_DEBUG') == '1'
    )
