from flask import Flask, render_template, request, jsonify, session
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException
import sqlite3
import os
import hashlib
import base64
import unicodedata
from datetime import datetime
from dotenv import load_dotenv
import requests
import re
from urllib.parse import urlparse
import time
import json
import whois

load_dotenv()

app = Flask(__name__)

# ============= SECRETS (from .env ONLY - no hardcoded fallbacks) =============
app.secret_key = os.getenv('SECRET_KEY')
OTX_KEY = os.getenv('OTX_KEY')
VIRUSTOTAL_KEY = os.getenv('VIRUSTOTAL_KEY')
MXTOOLBOX_KEY = os.getenv('MXTOOLBOX_KEY')
ADMIN_USER = os.getenv('ADMIN_USER')
ADMIN_PASS = os.getenv('ADMIN_PASS')

_required = {
    'SECRET_KEY': app.secret_key, 'OTX_KEY': OTX_KEY, 'VIRUSTOTAL_KEY': VIRUSTOTAL_KEY,
    'MXTOOLBOX_KEY': MXTOOLBOX_KEY, 'ADMIN_USER': ADMIN_USER, 'ADMIN_PASS': ADMIN_PASS
}
_missing = [k for k, v in _required.items() if not v]
if _missing:
    raise RuntimeError(
        "Missing required .env values: " + ", ".join(_missing) +
        ". Create a .env file next to app.py with these keys set (see .env template)."
    )

CORS(app)

# Global safety net: guarantees every /api/ route returns valid JSON even if
# it crashes unexpectedly or a malformed request hits it, instead of Flask's
# default HTML error page (which breaks frontend response.json() calls).
# معالج أخطاء عام: يرجّع JSON بدل صفحة HTML حتى الواجهة ما تنكسر
@app.errorhandler(Exception)
def handle_uncaught_exception(e):
    if isinstance(e, HTTPException):
        if request.path.startswith('/api/'):
            return jsonify({
                'success': False,
                'error': 'request_error',
                'message': e.description or str(e)
            }), e.code
        return e
    import traceback
    print("[UNCAUGHT ERROR] " + str(e))
    traceback.print_exc()
    return jsonify({
        'success': False,
        'error': 'server_error',
        'message': 'Server error: ' + str(e)
    }), 500

print("\n" + "="*70)
print("[CyberTrain] Advanced Email Spoofing Detection Engine")
print("="*70)
print("[OK] API #1 - OTX AlienVault (Domain Reputation)")
print("[OK] API #2 - VirusTotal (URL Scanning)")
print("[OK] API #3 - MXToolbox (Email Headers)")
print("="*70 + "\n")

DATABASE_URL = os.getenv('DATABASE_URL')
USE_PG = bool(DATABASE_URL)
if USE_PG:
    import psycopg2
    import psycopg2.extras
    DBIntegrityError = psycopg2.IntegrityError
else:
    DBIntegrityError = sqlite3.IntegrityError


class _PGResult:
    """Wraps a psycopg2 cursor (its lastrowid is read-only) and adds lastrowid."""
    # يجهّز التقرير الفارغ وعدّاد نقاط الخطورة لكل عملية فحص
    def __init__(self, cur, lastrowid=None):
        self._cur = cur
        self.lastrowid = lastrowid

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()


class _PGConn:
    """Wrapper so the existing db.execute('...?...') code works on Postgres too."""
    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, params=()):
        cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        sql = sql.replace('?', '%s')
        is_insert = sql.lstrip().upper().startswith('INSERT')
        if is_insert:
            sql += ' RETURNING id'
        cur.execute(sql, params)
        last_id = cur.fetchone()['id'] if is_insert else None
        return _PGResult(cur, last_id)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


# يفتح اتصال قاعدة البيانات: PostgreSQL إذا في DATABASE_URL وإلا SQLite
def get_db():
    if USE_PG:
        return _PGConn(psycopg2.connect(DATABASE_URL))
    db = sqlite3.connect('cyber_train.db')
    db.row_factory = sqlite3.Row
    return db

# ينشئ الجداول أول مرة (مستخدمين، نتائج، فحوصات، تعهدات)
def init_db():
    if USE_PG:
        return  # tables already created on Neon
    db = get_db()
    db.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT,
            created_at TIMESTAMP,
            pledge_accepted INTEGER DEFAULT 0,
            pledge_accepted_at TIMESTAMP
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS exam_results (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            exam_type TEXT,
            level TEXT,
            score INTEGER,
            total INTEGER,
            created_at TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS email_checks (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            sender TEXT,
            risk_level TEXT,
            risk_score INTEGER,
            created_at TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS policy_acknowledgments (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            policy_version TEXT,
            accepted_at TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    # ترقية قاعدة بيانات قديمة (لو الجدول موجود من قبل بدون عمود التعهد)
    try:
        db.execute('ALTER TABLE users ADD COLUMN pledge_accepted INTEGER DEFAULT 0')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE users ADD COLUMN pledge_accepted_at TIMESTAMP')
    except sqlite3.OperationalError:
        pass
    db.commit()
    db.close()

# تنشئ الجداول فور تحميل الملف (يشتغل مع Gunicorn ومع python app.py على حد سواء)
init_db()

# يعرض الصفحة الرئيسية للموقع
@app.route('/')
def index():
    return render_template('index.html')

# تسجيل موظف جديد: يتحقق من قوة كلمة المرور ويخزنها مشفرة (hash)
@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'success': False, 'message': 'Username and password are required'}), 400

    # شرط قوة كلمة المرور (الفحص بالسيرفر لأنه فحص المتصفح ممكن يتجاوزه أي حدا)
    if (len(password) < 8 or not re.search(r'[A-Za-z]', password)
            or not re.search(r'[0-9]', password) or not re.search(r'[^A-Za-z0-9\s]', password)):
        return jsonify({'success': False, 'message':
                        'Password must be at least 8 characters and include letters, numbers and symbols'}), 400

    password_hash = generate_password_hash(password)

    db = get_db()
    try:
        cursor = db.execute(
            'INSERT INTO users (username, password, email, created_at, pledge_accepted) VALUES (?, ?, ?, ?, 0)',
            (username, password_hash, None, datetime.now())
        )
        db.commit()
        new_user_id = cursor.lastrowid

        # تسجيل دخول تلقائي بعد التسجيل، عشان نقدر نعرض شاشة التعهد فوراً
        session['user_id'] = new_user_id
        session['username'] = username

        return jsonify({
            'success': True,
            'message': 'Registration successful',
            'needs_pledge': True
        })
    except DBIntegrityError:
        db.rollback()
        return jsonify({'success': False, 'message': 'Username already exists'}), 400
    finally:
        db.close()

# تسجيل الدخول: يقارن كلمة المرور بالنسخة المشفرة ويفتح جلسة (session)
@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username')
    password = data.get('password')

    db = get_db()
    user = db.execute(
        'SELECT id, username, password, pledge_accepted FROM users WHERE username = ?',
        (username,)
    ).fetchone()

    if not user:
        db.close()
        return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

    valid = check_password_hash(user['password'], password)

    # توافق مع الحسابات القديمة اللي كانت كلمة مرورها محفوظة نص عادي قبل
    # ما نضيف التشفير - لو تطابقت كنص عادي، سجّل دخول ورقّي كلمة المرور
    # تلقائياً لتشفير آمن، هذا بيصير مرة وحدة بس لكل حساب.
    if not valid and user['password'] == password:
        valid = True
        db.execute('UPDATE users SET password = ? WHERE id = ?', (generate_password_hash(password), user['id']))
        db.commit()

    db.close()

    if valid:
        session['user_id'] = user['id']
        session['username'] = user['username']
        return jsonify({
            'success': True,
            'message': 'Login successful',
            'needs_pledge': not bool(user['pledge_accepted'])
        })
    else:
        return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

# يحفظ موافقة الموظف على التعهد الأمني مع الوقت وعنوان IP
@app.route('/api/accept-pledge', methods=['POST'])
def accept_pledge():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Not logged in'}), 401

    db = get_db()
    db.execute(
        'UPDATE users SET pledge_accepted = 1, pledge_accepted_at = ? WHERE id = ?',
        (datetime.now(), session['user_id'])
    )
    db.commit()
    # سجل مستقل لكل موافقة (لا يعطّل القبول لو فشل)
    try:
        ip = (request.headers.get('X-Forwarded-For') or request.remote_addr or '').split(',')[0].strip()
        db.execute(
            'INSERT INTO policy_acknowledgments (user_id, policy_version, accepted_at, ip_address) VALUES (?, ?, ?, ?)',
            (session['user_id'], 'v1', datetime.now(), ip)
        )
        db.commit()
    except Exception as ack_err:
        try:
            db.rollback()
        except Exception:
            pass
        print("[WARN] Could not log policy acknowledgment: " + str(ack_err))
    db.close()
    return jsonify({'success': True, 'message': 'Pledge accepted'})

# دخول الأدمن ببيانات من متغيرات البيئة حتى ما تكون مكتوبة بالكود
@app.route('/api/admin-login', methods=['POST'])
def admin_login():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    
    if username == ADMIN_USER and password == ADMIN_PASS:
        session['admin'] = True
        return jsonify({'success': True, 'message': 'Admin login successful'})
    else:
        return jsonify({'success': False, 'message': 'Invalid admin credentials'}), 401

# =============== COMPREHENSIVE EMAIL ANALYSIS ENGINE ===============

# يستخرج الدومين الأساسي من الدومين الفرعي
def registrable_domain(domain):
    """mail.emochi.com -> emochi.com ، mail.example.com.jo -> example.com.jo"""
    parts = domain.lower().strip('.').split('.')
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ('com', 'co', 'net', 'org', 'gov', 'edu', 'ac'):
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


class ComprehensiveEmailAnalyzer:
    """
    Comprehensive Email Spoofing Detection with Detailed Report
    Analyzes all aspects: Domain, URLs, Headers, SPF, DKIM, DMARC
    """
    
    def __init__(self):
        self.risk_score = 0
        self.report = {
            'email_info': {},
            'api_1_otx': {},
            'api_2_virustotal': {},
            'api_3_mxtoolbox': {},
            'api_4_whois': {},
            'api_5_attachment': {},
            'advanced_checks': {},
            'pattern_analysis': {},
            'security_checks': {},
            'overall_assessment': {},
            'recommendations': []
        }
    
    # يستخرج العنوان والاسم المعروض والدومين من خانة المرسل
    def analyze_sender_email(self, sender):
        """تحليل بيانات البريل من المُرسل"""
        # تنظيف الإيميل من علامات < > ومسافات زائدة، تحسباً للصق رأس بريد كامل
        # مثال: '"Name" <user@domain.com>' أو 'user@domain.com>' يتحول إلى 'user@domain.com'
        sender = sender.strip()

        # لو جاي بصيغة "Display Name <email>" نحتفظ بالاسم المعروض لفحص
        # تزوير اسم العرض (Display Name Spoofing) لاحقاً
        display_name = None
        name_match = re.match(r'^\s*"?([^"<]*)"?\s*<([^<>]+)>', sender)
        if name_match:
            display_name = name_match.group(1).strip() or None

        match = re.search(r'[\w.+-]+@[\w-]+\.[\w.-]+', sender)
        if match:
            sender = match.group(0)

        if '@' not in sender:
            self.report['email_info'] = {
                'status': 'INVALID',
                'error': 'Email format is invalid'
            }
            return None
        
        domain = sender.split('@')[1].lower()
        username = sender.split('@')[0].lower()
        
        self.report['email_info'] = {
            'full_email': sender,
            'display_name': display_name,
            'username': username,
            'domain': domain,
            'domain_extension': domain.split('.')[-1] if '.' in domain else 'unknown'
        }
        
        return domain

    # أشهر البراندات المستهدفة عادةً بالتزوير - تستخدم لكشف الدومينات
    # الشبيهة (Typosquatting) حتى لو الدومين جديد كلياً وما طلع بأي قاعدة
    # بيانات تهديدات بعد.
    KNOWN_BRAND_DOMAINS = [
        'paypal.com', 'microsoft.com', 'apple.com', 'google.com', 'amazon.com',
        'facebook.com', 'instagram.com', 'linkedin.com', 'netflix.com',
        'dropbox.com', 'docusign.com', 'adobe.com', 'bankofamerica.com',
        'chase.com', 'wellsfargo.com', 'americanexpress.com', 'hsbc.com',
        'dhl.com', 'fedex.com', 'ups.com', 'usps.com', 'outlook.com',
        'office365.com', 'zoom.us', 'salesforce.com', 'stripe.com',
        'gmail.com', 'yahoo.com', 'irs.gov'
    ]

    # كلمات عامة كتير موجودة بدومينات شرعية (webmail.company.com...) - لو
    # قارناها لحالها مع البراندات بنطلع بنتايج غلط (مثلاً "mail" قريبة من
    # "gmail" بحرف وحد بس ما إلها علاقة بمحاولة تزوير).
    GENERIC_INFRA_WORDS = {
        'mail', 'team', 'help', 'support', 'service', 'secure', 'verify',
        'account', 'accounts', 'update', 'news', 'info', 'portal', 'login',
        'admin', 'web', 'site', 'app', 'online', 'alert', 'alerts', 'my',
        'the', 'get', 'new'
    }

    # يحسب عدد الأحرف المختلفة بين كلمتين (لكشف الأخطاء المقصودة)
    @staticmethod
    def _levenshtein(a, b):
        if a == b:
            return 0
        if len(a) < len(b):
            a, b = b, a
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            curr = [i] + [0] * len(b)
            for j, cb in enumerate(b, 1):
                curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb))
            prev = curr
        return prev[-1]

    # يكشف الدومينات اللي بتقلّد شركات معروفة
    def detect_typosquatting(self, domain):
        """يكشف الأخطاء الإملائية بالدومين، واسم البراند المحشور داخل دومين غريب"""
        result = {'is_suspicious': False, 'matched_brand': None, 'distance': None}
        org = registrable_domain(domain)
        brands = {b.split('.')[0]: b for b in self.KNOWN_BRAND_DOMAINS}
        name = org.split('.')[0]
        if domain in self.KNOWN_BRAND_DOMAINS or org in self.KNOWN_BRAND_DOMAINS or name in brands:
            return result

        tokens = [t for t in re.split(r'[^a-z0-9]+', name)
                  if len(t) >= 4 and t not in self.GENERIC_INFRA_WORDS]
        sub_labels = domain[:-len(org)].strip('.').split('.')

        # اسم البراند نفسه داخل دومين مش تابع إله (paypal-secure.net)
        for token in tokens + sub_labels:
            if len(token) >= 4 and token in brands:
                result.update(is_suspicious=True, matched_brand=brands[token], distance=0)
                return result

        # خطأ إملائي (paypa1 ، faceb00k)
        for token in tokens:
            for root, brand in brands.items():
                allowed = 2 if len(root) >= 8 else 1
                if len(root) >= 5 and self._levenshtein(token, root) <= allowed:
                    result.update(is_suspicious=True, matched_brand=brand,
                                  distance=self._levenshtein(token, root))
                    return result
        return result

    # يكشف الحروف من أبجديات ثانية اللي بتشبه الإنجليزية
    def detect_homograph(self, domain):
        """يكشف حروف من أبجديات ثانية (سيريلية/يونانية) تشبه اللاتينية بصرياً بالدومين"""
        scripts_found = set()
        for ch in domain:
            if ch.isascii():
                continue
            try:
                name = unicodedata.name(ch)
            except ValueError:
                name = ''
            if 'CYRILLIC' in name:
                scripts_found.add('Cyrillic')
            elif 'GREEK' in name:
                scripts_found.add('Greek')
            else:
                scripts_found.add('Other non-Latin')
        return {'is_suspicious': len(scripts_found) > 0, 'scripts_found': list(scripts_found)}

    # يكشف اسم عرض فيه اسم شركة والدومين مش إلها
    def check_display_name_spoofing(self, display_name, domain):
        """لو اسم العرض فيه اسم براند بس الدومين الفعلي مختلف تماماً"""
        result = {'is_suspicious': False, 'claimed_brand': None}
        if not display_name:
            return result
        name_lower = display_name.lower()
        for brand in self.KNOWN_BRAND_DOMAINS:
            brand_name = brand.split('.')[0]
            if brand_name in name_lower and brand not in domain and domain not in brand:
                result.update(is_suspicious=True, claimed_brand=brand)
                break
        return result

    # يقرأ نتائج SPF وDKIM وDMARC وReply-To من الهيدرز الخام
    def parse_raw_headers(self, raw_headers):
        """يقرأ Authentication-Results (اللي سيرفر البريد الحقيقي حسبها وقت الاستلام - أدق من إعادة الفحص لاحقاً) وباقي الهيدرز"""
        result = {
            'provided': bool(raw_headers and raw_headers.strip()),
            'auth_results': {'spf': None, 'dkim': None, 'dmarc': None},
            'reply_to': None,
            'received_hop_count': 0
        }
        if not result['provided']:
            return result

        # الهيدرز بتنتهي عند أول سطر فاضي، وكل ما بعده نص الرسالة
        raw_headers = re.split(r'\r?\n[ \t]*\r?\n', raw_headers.lstrip(), maxsplit=1)[0]

        # Gmail يكتب النتيجة على عدة أسطر: ناخذ كل شي لحد بداية الهيدر التالي
        auth_match = re.search(
            r'^[ \t]*Authentication-Results:(.*?)(?=^[A-Za-z][A-Za-z0-9-]*:|\Z)',
            raw_headers, re.IGNORECASE | re.MULTILINE | re.DOTALL)
        if auth_match:
            block = auth_match.group(1)
            for mech in ['spf', 'dkim', 'dmarc']:
                found = [v.lower() for v in re.findall(r'\b' + mech + r'\s*=\s*(\w+)', block, re.IGNORECASE)]
                if found:
                    # ممكن يكون في أكثر من توقيع DKIM: نجاح واحد بيكفي
                    result['auth_results'][mech] = 'pass' if 'pass' in found else found[0]
            for key, pattern in (('mailfrom', r'smtp\.mailfrom="?([^";\s]+)'),
                                 ('header_from', r'header\.from="?([^";\s]+)')):
                m = re.search(pattern, block, re.IGNORECASE)
                if m:
                    result[key + '_domain'] = m.group(1).split('@')[-1].lower()

        reply_match = re.search(r'Reply-To:\s*.*?<?([^\s<>\r\n]+@[^\s<>\r\n]+)>?', raw_headers, re.IGNORECASE)
        if reply_match:
            result['reply_to'] = reply_match.group(1)

        result['received_hop_count'] = len(re.findall(r'^Received:', raw_headers, re.IGNORECASE | re.MULTILINE))
        return result

    # إذا الرسالة نجحت بالتحقق لنفس الدومين نلغي نقاط فحص DNS المقابلة
    def apply_header_results(self, domain, headers):
        """نتيجة التحقق الفعلية للرسالة أدق من فحص DNS، إذا كانت لنفس دومين المرسل"""
        mx = self.report.get('api_3_mxtoolbox') or {}
        checks = mx.get('checks')
        if not checks:
            return
        results = headers['auth_results']
        org = registrable_domain(domain)

        def same_org(key):
            other = headers.get(key)
            return bool(other) and registrable_domain(other) == org

        verified = []
        if results.get('dmarc') == 'pass' and same_org('header_from_domain'):
            verified = ['spf', 'dmarc']
        elif results.get('spf') == 'pass' and same_org('mailfrom_domain'):
            verified = ['spf']

        for key in verified:
            check = checks[key]
            self.risk_score -= check.pop('risk_points', 0)
            check.update(state='ok', valid=True,
                         interpretation=check['check'] + ': verified for this email (message headers)')

        if verified and not any(c['state'] == 'unverified' for c in checks.values()):
            mx['status'] = 'completed'
            missing = {k for k, c in checks.items() if c['state'] == 'missing'}
            mx['email_health_score'] = 100 - sum(
                w for k, w in (('spf', 30), ('dmarc', 30), ('mx_records', 40)) if k in missing)

    # يشغّل الفحوصات المحلية ويضيف نقاطها
    def run_advanced_checks(self, domain, display_name, raw_headers):
        """فحوصات إضافية ما بتعتمد على أي قاعدة بيانات تهديدات معروفة سلفاً - بتشتغل حتى على دومين جديد بالكامل"""
        checks = {}

        typo = self.detect_typosquatting(domain)
        checks['typosquatting'] = typo
        if typo['is_suspicious']:
            checks['typosquatting']['risk_points'] = 35
            self.risk_score += 35

        homograph = self.detect_homograph(domain)
        checks['homograph'] = homograph
        if homograph['is_suspicious']:
            checks['homograph']['risk_points'] = 30
            self.risk_score += 30

        dn_spoof = self.check_display_name_spoofing(display_name, domain)
        checks['display_name_spoofing'] = dn_spoof
        if dn_spoof['is_suspicious']:
            checks['display_name_spoofing']['risk_points'] = 25
            self.risk_score += 25

        headers = self.parse_raw_headers(raw_headers)
        checks['headers'] = headers

        if headers['provided']:
            self.apply_header_results(domain, headers)

            auth_failures = []
            dmarc_passed = headers['auth_results'].get('dmarc') == 'pass'
            for mech in ['spf', 'dkim', 'dmarc']:
                result = headers['auth_results'].get(mech)
                if not dmarc_passed and result in ('fail', 'softfail', 'permerror'):
                    auth_failures.append(mech.upper() + ' = ' + result + ' (per Authentication-Results header)')
                    self.risk_score += 15
            if auth_failures:
                checks['auth_failures'] = auth_failures

            if headers['reply_to']:
                reply_domain = headers['reply_to'].split('@')[-1].lower() if '@' in headers['reply_to'] else ''
                if reply_domain and registrable_domain(reply_domain) != registrable_domain(domain):
                    checks['reply_to_mismatch'] = {
                        'is_suspicious': True,
                        'reply_to_domain': reply_domain,
                        'sender_domain': domain
                    }
                    self.risk_score += 20

        self.report['advanced_checks'] = checks
        return checks

    # يفحص المرفق ببصمته (SHA256) عبر VirusTotal
    def api5_attachment_scan(self, attachment_base64, attachment_filename):
        """API #5: VirusTotal - فحص المرفق عن طريق بصمة الملف (SHA256) بدون رفع محتوى الملف كامل ما أمكن"""
        print("\n[API #5] VirusTotal - Attachment Scan")

        api_data = {
            'api_name': 'VirusTotal (Attachment)',
            'check_type': 'File Hash Reputation',
            'status': 'pending',
            'filename': attachment_filename,
            'findings': {}
        }

        if not attachment_base64:
            api_data['status'] = 'no_attachment'
            self.report['api_5_attachment'] = api_data
            return api_data

        if not VIRUSTOTAL_KEY:
            api_data['status'] = 'not_configured'
            api_data['error'] = 'VIRUSTOTAL_KEY is not set in .env - attachment check was skipped'
            self.report['api_5_attachment'] = api_data
            return api_data

        try:
            # الـ base64 ممكن يجيلنا بصيغة data URL (data:...;base64,XXXX)
            if ',' in attachment_base64 and attachment_base64.strip().startswith('data:'):
                attachment_base64 = attachment_base64.split(',', 1)[1]

            file_bytes = base64.b64decode(attachment_base64)

            # حد 32MB - نفس حد الرفع المباشر المجاني عند VirusTotal
            if len(file_bytes) > 32 * 1024 * 1024:
                api_data['status'] = 'error'
                api_data['error'] = 'File too large (over 32MB) - not scanned'
                self.report['api_5_attachment'] = api_data
                return api_data

            file_hash = hashlib.sha256(file_bytes).hexdigest()
            api_data['findings']['sha256'] = file_hash
            api_data['findings']['size_bytes'] = len(file_bytes)

            headers = {'x-apikey': VIRUSTOTAL_KEY}
            lookup = requests.get(
                'https://www.virustotal.com/api/v3/files/' + file_hash,
                headers=headers, timeout=15
            )

            if lookup.status_code == 200:
                data = lookup.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                total = sum(stats.values()) if stats else 0

                api_data['status'] = 'completed'
                api_data['findings'].update({
                    'known_to_virustotal': True,
                    'malicious_vendors': malicious,
                    'suspicious_vendors': suspicious,
                    'total_vendors': total
                })

                if malicious > 0:
                    api_data['findings']['verdict'] = 'MALICIOUS - flagged by ' + str(malicious) + ' security vendors'
                    risk_points = 50
                    self.risk_score += risk_points
                    api_data['risk_points'] = risk_points
                elif suspicious > 0:
                    api_data['findings']['verdict'] = 'SUSPICIOUS - flagged by ' + str(suspicious) + ' security vendors'
                    risk_points = 25
                    self.risk_score += risk_points
                    api_data['risk_points'] = risk_points
                else:
                    api_data['findings']['verdict'] = 'CLEAN - no security vendor flagged this exact file'

            elif lookup.status_code == 404:
                # VirusTotal ما شاف هالملف بالضبط قبل هيك (بصمة جديدة) - منرفعه
                # يتفحص لأول مرة، بس نتيجته ما بتكون جاهزة فوراً (تحليل غير متزامن)
                api_data['findings']['known_to_virustotal'] = False
                try:
                    submit = requests.post(
                        'https://www.virustotal.com/api/v3/files',
                        headers=headers,
                        files={'file': (attachment_filename or 'attachment', file_bytes)},
                        timeout=30
                    )
                    if submit.status_code in (200, 201):
                        api_data['status'] = 'submitted'
                        api_data['findings']['verdict'] = 'UNKNOWN FILE - never seen before, submitted for fresh analysis (results take a few minutes on VirusTotal\'s site, not reflected in this report)'
                        # ملف غير معروف كلياً بلا نتيجة فورية = مؤشر حذر خفيف لحد ما تظهر النتيجة
                        api_data['risk_points'] = 10
                        self.risk_score += 10
                    else:
                        api_data['status'] = 'error'
                        api_data['error'] = 'HTTP ' + str(submit.status_code) + ' while submitting for analysis'
                except Exception as submit_err:
                    api_data['status'] = 'error'
                    api_data['error'] = str(submit_err)
            else:
                api_data['status'] = 'error'
                api_data['error'] = 'HTTP ' + str(lookup.status_code)

        except Exception as e:
            api_data['status'] = 'error'
            api_data['error'] = str(e)
            print("  ERROR: " + str(e))

        self.report['api_5_attachment'] = api_data
        return api_data

    # يسأل OTX إذا الدومين مذكور بتقارير تهديدات
    def api1_otx_domain_check(self, domain):
        """API #1: OTX AlienVault - فحص سمعة الـ Domain"""
        print("\n[API #1] OTX AlienVault - Domain Reputation Check")
        print("Domain: " + domain)
        
        api_data = {
            'api_name': 'OTX AlienVault',
            'check_type': 'Domain Reputation & Threat Intelligence',
            'status': 'pending',
            'findings': {},
            'risk_assessment': {}
        }
        
        try:
            headers = {'X-OTX-API-KEY': OTX_KEY}
            response = requests.get(
                'https://otx.alienvault.com/api/v1/indicators/domain/' + domain,
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                reputation = data.get('reputation', 0)
                pulse_count = len(data.get('pulse_info', {}).get('pulses', []))
                
                api_data['status'] = 'completed'
                api_data['findings'] = {
                    'reputation_score': reputation,
                    'threat_pulses_count': pulse_count,
                    'reputation_interpretation': self._interpret_reputation(reputation),
                    'pulse_interpretation': self._interpret_pulses(pulse_count)
                }
                
                # تقييم المخاطر
                risk_points = 0
                risk_reasons = []
                
                if reputation < -50:
                    risk_points += 35
                    risk_reasons.append('Domain has EXTREMELY NEGATIVE reputation (' + str(reputation) + ')')
                elif reputation < 0:
                    risk_points += 20
                    risk_reasons.append('Domain has negative reputation (' + str(reputation) + ')')
                
                if pulse_count > 5:
                    risk_points += 25
                    risk_reasons.append('Domain appears in ' + str(pulse_count) + ' THREAT INTELLIGENCE REPORTS')
                elif pulse_count > 0:
                    risk_points += 12
                    risk_reasons.append('Domain appears in ' + str(pulse_count) + ' threat intelligence reports')
                
                api_data['risk_assessment'] = {
                    'risk_points': risk_points,
                    'reasons': risk_reasons,
                    'severity': 'CRITICAL' if risk_points >= 35 else 'HIGH' if risk_points >= 20 else 'MEDIUM' if risk_points > 0 else 'LOW'
                }
                
                self.risk_score += risk_points
                
                print("  Reputation: " + str(reputation))
                print("  Threat Pulses: " + str(pulse_count))
                print("  Risk Points: " + str(risk_points))
            else:
                api_data['status'] = 'error'
                api_data['error'] = 'HTTP ' + str(response.status_code)
                
        except Exception as e:
            api_data['status'] = 'error'
            api_data['error'] = str(e)
            print("  ERROR: " + str(e))
        
        self.report['api_1_otx'] = api_data
        return api_data
    
    MAX_URLS = 3          # الخطة المجانية: 4 طلبات بالدقيقة
    VT_TIME_BUDGET = 15   # ثواني، حتى ما ينقطع الطلب على Render

    # يجيب تقرير الرابط، أو يرسله للفحص ويستنى النتيجة
    def _scan_url(self, url, deadline):
        """يرجّع (إحصائيات، None) أو (None، سبب عدم الفحص)"""
        base = 'https://www.virustotal.com/api/v3'
        headers = {'x-apikey': VIRUSTOTAL_KEY}

        def failed(code):
            return None, 'VirusTotal rate limit reached' if code == 429 else 'HTTP ' + str(code)

        # 1) هل في تقرير جاهز لهالرابط؟
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
        res = requests.get(base + '/urls/' + url_id, headers=headers, timeout=8)
        if res.status_code == 200:
            stats = res.json()['data']['attributes'].get('last_analysis_stats', {})
            if sum(stats.values()) > 0:
                return stats, None
        elif res.status_code != 404:
            return failed(res.status_code)

        # 2) رابط جديد: نرسله ونستنى نتيجة التحليل من /analyses/
        res = requests.post(base + '/urls', headers=headers, data={'url': url}, timeout=8)
        if res.status_code != 200:
            return failed(res.status_code)
        analysis_id = res.json()['data']['id']

        while time.time() + 5 <= deadline:
            time.sleep(5)
            res = requests.get(base + '/analyses/' + analysis_id, headers=headers, timeout=8)
            if res.status_code != 200:
                return failed(res.status_code)
            attrs = res.json()['data']['attributes']
            if attrs.get('status') == 'completed':
                return attrs.get('stats', {}), None
        return None, 'Analysis still running - check again in a few minutes'

    # يفحص روابط الرسالة ويعطي حكم لكل رابط
    def api2_virustotal_url_check(self, urls):
        """API #2: VirusTotal - فحص الروابط في البريل"""
        urls = list(dict.fromkeys(u.rstrip('.,;:!?)\'"') for u in urls))
        api_data = {
            'api_name': 'VirusTotal',
            'check_type': 'URL Malware & Phishing Detection',
            'status': 'no_urls' if not urls else 'completed',
            'urls_found': len(urls),
            'urls_analysis': []
        }
        deadline = time.time() + self.VT_TIME_BUDGET

        for index, url in enumerate(urls):
            item = {'url': url, 'verdict': 'NOT_CHECKED'}
            stats, reason = None, None
            if index >= self.MAX_URLS:
                reason = 'Only the first ' + str(self.MAX_URLS) + ' links are scanned'
            elif time.time() >= deadline:
                reason = 'Time limit reached'
            else:
                try:
                    stats, reason = self._scan_url(url, deadline)
                except Exception as e:
                    reason = str(e)

            if stats and sum(stats.values()) > 0:
                bad = stats.get('malicious', 0)
                odd = stats.get('suspicious', 0)
                item['malicious_vendors'] = bad
                item['suspicious_vendors'] = odd
                item['total_vendors'] = sum(stats.values())
                # محرك واحد لحاله ممكن يكون إنذار كاذب
                if bad >= 2:
                    item['verdict'] = 'MALICIOUS'
                    self.risk_score += 40
                elif bad or odd:
                    item['verdict'] = 'SUSPICIOUS'
                    self.risk_score += 20
                else:
                    item['verdict'] = 'NO_DETECTIONS'
            else:
                item['reason'] = reason or 'No result returned'
                api_data['status'] = 'incomplete'

            print("  URL " + url + " -> " + item['verdict'] + " " + item.get('reason', ''))
            api_data['urls_analysis'].append(item)

        self.report['api_2_virustotal'] = api_data
        return api_data

    # طلب واحد من MXToolbox لسجل معين
    def _mx_lookup(self, command, domain):
        """يرجّع (state، عدد السجلات، سبب) - state: ok / weak / missing / unverified"""
        try:
            res = requests.get(
                'https://api.mxtoolbox.com/api/v1/Lookup/' + command + '/',
                params={'argument': domain},
                headers={'Authorization': MXTOOLBOX_KEY},
                timeout=8)
            if res.status_code != 200:
                return 'unverified', 0, 'HTTP ' + str(res.status_code)
            data = res.json()
        except Exception as e:
            return 'unverified', 0, str(e)

        failed = [str(i.get('Name', '')).lower() for i in data.get('Failed') or []]
        passed = data.get('Passed') or []
        records = data.get('Information') or []
        if any('record published' in n for n in failed):
            return 'missing', 0, ''
        if not (passed or records or failed or data.get('Warnings')):
            return 'unverified', 0, 'Empty or timed out response'
        if command == 'dmarc' and any('polic' in n for n in failed):
            return 'weak', len(records), ''
        return 'ok', len(records), ''

    # يتأكد من وجود SPF وDMARC وMX للدومين
    def api3_mxtoolbox_headers_check(self, domain):
        """API #3: MXToolbox - فحص SPF/DMARC/MX (DKIM يُقرأ من الهيدرز فقط)"""
        org = registrable_domain(domain)
        checks = {}
        settings = [('spf', 'spf', 'SPF', 5), ('dmarc', 'dmarc', 'DMARC', 15),
                    ('mx_records', 'mx', 'MX', 20)]

        for key, command, label, points in settings:
            state, count, reason = self._mx_lookup(command, domain)
            # الدومين الفرعي بيورث DMARC (وبنتأكد من MX) من الدومين الأساسي
            if state == 'missing' and command != 'spf' and org != domain:
                state, count, reason = self._mx_lookup(command, org)

            check = {'check': label, 'state': state, 'valid': state in ('ok', 'weak')}
            if state == 'missing':
                check['risk_points'] = points
                check['interpretation'] = label + ' record is missing'
            elif state == 'weak':
                check['risk_points'] = 5
                check['interpretation'] = label + ' exists but the policy is not enforced'
            elif state == 'unverified':
                check['interpretation'] = 'Could not verify ' + label + ' (' + reason + ')'
            else:
                check['interpretation'] = label + ' record found'
            self.risk_score += check.get('risk_points', 0)
            checks[key] = check
            print("  " + label + ": " + state + " " + reason)

        unverified = [c['check'] for c in checks.values() if c['state'] == 'unverified']
        api_data = {
            'api_name': 'MXToolbox',
            'check_type': 'Email Authentication (SPF, DMARC, MX)',
            'status': 'incomplete' if unverified else 'completed',
            'domain': domain,
            'checks': checks
        }
        # ما بنعطي علامة صحة إلا إذا قدرنا نفحص الثلاثة
        if not unverified:
            missing = {k for k, c in checks.items() if c['state'] == 'missing'}
            api_data['email_health_score'] = 100 - sum(
                w for k, w in (('spf', 30), ('dmarc', 30), ('mx_records', 40)) if k in missing)

        self.report['api_3_mxtoolbox'] = api_data
        return api_data

    # يحسب عمر الدومين لأن دومينات التصيّد غالباً جديدة
    def api4_whois_domain_age(self, domain):
        """API #4: WHOIS - فحص عمر النطاق (يكشف نطاقات اليوم الأول Zero-Day)"""
        print("\n[API #4] WHOIS - Domain Age Check")
        print("Domain: " + domain)

        api_data = {
            'api_name': 'WHOIS',
            'check_type': 'Domain Registration Age',
            'status': 'pending',
            'findings': {},
            'risk_assessment': {}
        }

        try:
            w = whois.whois(registrable_domain(domain))
            creation_date = w.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if isinstance(creation_date, datetime):
                creation_date = creation_date.replace(tzinfo=None)

            if not isinstance(creation_date, datetime):
                api_data['status'] = 'unknown'
                api_data['findings'] = {
                    'interpretation': 'Could not determine domain age (no creation date returned)'
                }
                risk_points = 10
                api_data['risk_assessment'] = {
                    'risk_points': risk_points,
                    'reasons': ['Domain age could not be verified - treated as mildly suspicious'],
                    'severity': 'LOW'
                }
                self.risk_score += risk_points
            else:
                age_days = (datetime.now() - creation_date).days
                risk_points = 0
                severity = 'LOW'
                reasons = []

                if age_days < 30:
                    risk_points = 30
                    severity = 'CRITICAL'
                    reasons.append('Domain was registered only ' + str(age_days) + ' days ago')
                elif age_days < 180:
                    risk_points = 15
                    severity = 'MEDIUM'
                    reasons.append('Domain was registered ' + str(age_days) + ' days ago (under 6 months)')
                else:
                    severity = 'NONE'
                    reasons.append('Domain is ' + str(age_days) + ' days old - established domain')

                api_data['status'] = 'completed'
                api_data['findings'] = {
                    'creation_date': str(creation_date),
                    'age_days': age_days,
                    'interpretation': reasons[0]
                }
                api_data['risk_assessment'] = {
                    'risk_points': risk_points,
                    'reasons': reasons,
                    'severity': severity
                }
                self.risk_score += risk_points

                print("  Domain age: " + str(age_days) + " days")

        except Exception as e:
            api_data['status'] = 'error'
            api_data['error'] = str(e)
            print("  ERROR: " + str(e))

        self.report['api_4_whois'] = api_data
        return api_data
    
    # يبحث بالنص عن الاستعجال والتحية العامة والأخطاء الإملائية
    def detect_patterns(self, subject, body):
        """تحليل أنماط النص المريبة"""
        print("\n[STEP 4] Content Pattern Analysis")
        
        text = (subject + " " + body).lower()
        patterns = {
            'urgency_keywords': [],
            'suspicious_phrases': [],
            'generic_greetings': [],
            'grammar_errors': []
        }
        
        # Urgency keywords
        urgency_list = [
            'verify account', 'confirm password', 'click here', 'urgent',
            'act now', '24 hour', 'immediate', 'suspended', 'locked',
            'unusual activity', 'security alert', 're-enter', 're-verify',
            'confirm identity', 'update payment'
        ]
        
        for keyword in urgency_list:
            if keyword in text:
                patterns['urgency_keywords'].append(keyword)
        
        # Generic greetings
        greetings = ['dear user', 'dear customer', 'account holder', 'valued customer']
        for greeting in greetings:
            if greeting in text:
                patterns['generic_greetings'].append(greeting)
        
        # Grammar errors
        errors = ['recieve', 'occured', 'bussiness', 'knowlege', 'seperete']
        for error in errors:
            if error in text:
                patterns['grammar_errors'].append(error)
        
        # Risk scoring
        pattern_risk = 0
        if len(patterns['urgency_keywords']) >= 2:
            pattern_risk += 15
        elif len(patterns['urgency_keywords']) >= 1:
            pattern_risk += 8
        
        if len(patterns['generic_greetings']) > 0:
            pattern_risk += 8
        
        if len(patterns['grammar_errors']) > 0:
            pattern_risk += 5
        
        self.risk_score += pattern_risk
        
        self.report['pattern_analysis'] = {
            'patterns_found': patterns,
            'risk_points': pattern_risk,
            'severity': 'HIGH' if pattern_risk > 15 else 'MEDIUM' if pattern_risk > 0 else 'NONE'
        }
    
    # يحوّل النقاط لمستوى خطورة وقرار وتوصيات
    def generate_assessment(self, sender, subject, body):
        """إنشاء تقييم شامل"""
        self.risk_score = min(max(self.risk_score, 0), 100)
        
        if self.risk_score >= 50:
            risk_level = 'CRITICAL'
            color = 'red'
        elif self.risk_score >= 30:
            risk_level = 'HIGH'
            color = 'orange'
        elif self.risk_score >= 15:
            risk_level = 'MEDIUM'
            color = 'yellow'
        else:
            risk_level = 'LOW'
            color = 'green'
        
        incomplete = []
        if self.report['api_1_otx'].get('status') == 'error':
            incomplete.append('OTX')
        if self.report['api_2_virustotal'].get('status') == 'incomplete':
            incomplete.append('Links')
        if self.report['api_3_mxtoolbox'].get('status') == 'incomplete':
            incomplete.append('SPF/DMARC/MX')
        if self.report['api_4_whois'].get('status') != 'completed':
            incomplete.append('Domain age')
        if self.report['api_5_attachment'].get('status') in ('error', 'submitted', 'not_configured'):
            incomplete.append('Attachment')

        self.report['overall_assessment'] = {
            'incomplete_checks': incomplete,
            'risk_level': risk_level,
            'risk_score': self.risk_score,
            'color': color,
            'summary': self._get_summary(risk_level),
            'decision': self._get_decision(risk_level),
            'action_required': risk_level in ['CRITICAL', 'HIGH']
        }
        
        # Recommendations
        recommendations = []
        
        if risk_level == 'CRITICAL':
            recommendations.append('DELETE this email immediately')
            recommendations.append('DO NOT click any links or open attachments')
            recommendations.append('Report as phishing to your email provider')
            recommendations.append('Notify your IT security team')
            recommendations.append('If you clicked any links, change your passwords immediately')
        
        elif risk_level == 'HIGH':
            recommendations.append('DO NOT respond to this email')
            recommendations.append('DO NOT click any links or download attachments')
            recommendations.append('Verify sender through official channels (call them directly)')
            recommendations.append('Report as suspicious to your email provider')
            recommendations.append('Consider notifying IT security team')
        
        elif risk_level == 'MEDIUM':
            recommendations.append('Be cautious before taking any action')
            recommendations.append('Verify sender independently before responding')
            recommendations.append('Do not provide sensitive information')
            recommendations.append('Check sender email address carefully')
        
        else:
            recommendations.append('Appears to be legitimate communication')
            recommendations.append('Normal email security practices apply')
        
        if incomplete and risk_level in ('LOW', 'MEDIUM'):
            recommendations = [r for r in recommendations if not r.startswith('Appears to be')]
            recommendations.insert(0, 'Some checks did not complete - do not open links or attachments until verified')
            if risk_level == 'LOW':
                self.report['overall_assessment']['decision'] = 'NOT VERIFIED - SOME CHECKS DID NOT COMPLETE'
                self.report['overall_assessment']['summary'] = 'No strong threat indicators found, but the analysis is incomplete.'

        self.report['recommendations'] = recommendations
    
    # يحوّل رقم السمعة لنص مفهوم
    def _interpret_reputation(self, reputation):
        if reputation < -50:
            return 'EXTREMELY NEGATIVE - Domain has very poor reputation'
        elif reputation < 0:
            return 'NEGATIVE - Domain shows negative indicators'
        else:
            return 'CLEAN - No negative indicators found'
    
    # يحوّل عدد التقارير لنص مفهوم
    def _interpret_pulses(self, count):
        if count > 5:
            return 'HIGHLY SUSPICIOUS - Domain appears in multiple threat reports'
        elif count > 0:
            return 'SUSPICIOUS - Domain has threat intelligence history'
        else:
            return 'CLEAN - No threat intelligence reports found'
    
    # ملخص النتيجة حسب مستوى الخطورة
    def _get_summary(self, risk_level):
        summaries = {
            'CRITICAL': 'This email presents CRITICAL RISK. Multiple indicators of phishing/spoofing detected.',
            'HIGH': 'This email presents HIGH RISK. Strong indicators of phishing/spoofing detected.',
            'MEDIUM': 'This email presents MODERATE RISK. Some suspicious indicators detected.',
            'LOW': 'This email presents LOW RISK. Appears to be legitimate communication.'
        }
        return summaries.get(risk_level, 'Unknown risk level')
    
    # القرار المقترح حسب مستوى الخطورة
    def _get_decision(self, risk_level):
        decisions = {
            'CRITICAL': 'DELETE IMMEDIATELY - HIGH CONFIDENCE THIS IS PHISHING',
            'HIGH': 'DO NOT INTERACT - LIKELY PHISHING',
            'MEDIUM': 'CAUTION REQUIRED - VERIFY BEFORE RESPONDING',
            'LOW': 'NO THREATS DETECTED - STAY CAUTIOUS'
        }
        return decisions.get(risk_level, 'Unknown')
    
    # الدالة الرئيسية: تشغّل كل الفحوصات بالترتيب
    def analyze(self, sender, subject, body, raw_headers=None, attachment_base64=None, attachment_filename=None):
        """تحليل شامل للبريل"""
        print("\n" + "="*70)
        print("[CyberTrain] COMPREHENSIVE EMAIL SECURITY ANALYSIS")
        print("="*70)
        
        # Step 1: Analyze sender
        domain = self.analyze_sender_email(sender)
        if not domain:
            return self.report
        
        # Step 2: OTX Domain Check
        self.api1_otx_domain_check(domain)

        # Step 3: VirusTotal URL Check
        urls = self._extract_urls(body)
        self.api2_virustotal_url_check(urls)

        # Step 4: MXToolbox Headers Check
        self.api3_mxtoolbox_headers_check(domain)

        # Step 5: WHOIS Domain Age Check
        self.api4_whois_domain_age(domain)

        # Step 6: Attachment scan (if one was submitted)
        self.api5_attachment_scan(attachment_base64, attachment_filename)

        # Step 7: Pattern Detection
        self.detect_patterns(subject, body)

        # Step 8: Advanced checks that don't depend on any external threat
        # database - typosquatting, homograph domains, display-name spoofing,
        # and (if raw headers were pasted) real Authentication-Results /
        # Reply-To mismatch.
        display_name = self.report.get('email_info', {}).get('display_name')
        self.run_advanced_checks(domain, display_name, raw_headers)
        
        # Step 9: Generate Assessment
        self.generate_assessment(sender, subject, body)
        
        print("\n" + "="*70)
        print("[RESULT] ANALYSIS COMPLETE")
        print("Risk Level: " + self.report['overall_assessment']['risk_level'])
        print("Risk Score: " + str(self.report['overall_assessment']['risk_score']) + "/100")
        print("="*70 + "\n")
        
        return self.report
    
    # يستخرج الروابط من نص الرسالة
    def _extract_urls(self, text):
        """استخراج الروابط من النص"""
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        return re.findall(url_pattern, text)

# نقطة الاتصال اللي بتستقبل طلب الفحص وتسجّل النتيجة للموظف
@app.route('/api/check-email', methods=['POST'])
def check_email():
    data = request.json
    sender = data.get('email', '')
    subject = data.get('subject', '')
    body = data.get('body', '')
    raw_headers = data.get('raw_headers', '')
    attachment_base64 = data.get('attachment_base64')
    attachment_filename = data.get('attachment_filename')

    try:
        analyzer = ComprehensiveEmailAnalyzer()
        report = analyzer.analyze(sender, subject, body, raw_headers, attachment_base64, attachment_filename)

        # حفظ نتيجة الفحص مربوطة بالموظف (لو مسجل دخول) عشان تظهر بلوحة الأدمن
        if 'user_id' in session:
            try:
                risk_level = report.get('overall_assessment', {}).get('risk_level', 'UNKNOWN')
                risk_score = report.get('overall_assessment', {}).get('risk_score', 0)
                db = get_db()
                db.execute(
                    'INSERT INTO email_checks (user_id, sender, risk_level, risk_score, created_at) VALUES (?, ?, ?, ?, ?)',
                    (session['user_id'], sender, risk_level, risk_score, datetime.now())
                )
                db.commit()
                db.close()
            except Exception as log_err:
                print("[WARN] Could not log email check: " + str(log_err))

        return jsonify(report)
    except Exception as e:
        print("[ERROR] Analysis Error: " + str(e))
        return jsonify({
            'error': 'analysis_failed',
            'message': 'Error during analysis: ' + str(e),
            'recommendation': 'Please try again or contact support'
        }), 500

# يحفظ نتيجة الامتحان للموظف المسجل
@app.route('/api/save-exam-result', methods=['POST'])
def save_exam_result():
    if 'user_id' not in session:
        return jsonify({'success': False}), 401
    
    data = request.json
    db = get_db()
    db.execute(
        'INSERT INTO exam_results (user_id, exam_type, level, score, total, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        (session['user_id'], data['type'], data['level'], data['score'], data['total'], datetime.now())
    )
    db.commit()
    db.close()
    return jsonify({'success': True})

# يرجّع نتائج الموظف نفسه فقط
@app.route('/api/get-user-results')
def get_user_results():
    if 'user_id' not in session:
        return jsonify([]), 401
    
    db = get_db()
    results = db.execute(
        'SELECT * FROM exam_results WHERE user_id = ? ORDER BY created_at DESC',
        (session['user_id'],)
    ).fetchall()
    db.close()
    return jsonify([dict(row) for row in results])

# بيانات لوحة الأدمن: المستخدمين والنتائج والفحوصات
@app.route('/api/admin/dashboard')
def admin_dashboard():
    if 'admin' not in session:
        return jsonify({'success': False}), 401

    db = get_db()

    # كل المستخدمين مع حالة التعهد الرقمي
    users = db.execute('''
        SELECT id, username, created_at, pledge_accepted, pledge_accepted_at
        FROM users
        ORDER BY created_at DESC
    ''').fetchall()

    # نتائج الامتحانات (كما كانت)
    exam_results = db.execute('''
        SELECT u.username, e.exam_type, e.level, e.score, e.total, e.created_at
        FROM exam_results e
        JOIN users u ON e.user_id = u.id
        ORDER BY e.created_at DESC
    ''').fetchall()

    # نتائج فحص الإيميل لكل موظف
    email_checks = db.execute('''
        SELECT u.username, c.sender, c.risk_level, c.risk_score, c.created_at
        FROM email_checks c
        JOIN users u ON c.user_id = u.id
        ORDER BY c.created_at DESC
    ''').fetchall()

    user_count = db.execute('SELECT COUNT(*) as count FROM users').fetchone()['count']
    pledged_count = db.execute('SELECT COUNT(*) as count FROM users WHERE pledge_accepted = 1').fetchone()['count']
    db.close()

    return jsonify({
        'total_users': user_count,
        'pledged_users': pledged_count,
        'users': [dict(row) for row in users],
        'results': [dict(row) for row in exam_results],
        'email_checks': [dict(row) for row in email_checks]
    })

# ينهي الجلسة
@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True})

if __name__ == '__main__':
    debug_mode = os.getenv('FLASK_DEBUG', 'False').lower() == 'true'
    port = int(os.getenv('PORT', 5000))
    app.run(debug=debug_mode, port=port)
