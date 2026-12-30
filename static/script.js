// =============== GLOBAL VARIABLES ===============
let currentUser = JSON.parse(localStorage.getItem('currentUser')) || null;
let currentExamType = null;
let currentExamLevel = null;
let currentExamQuestions = [];
let currentQuestionIndex = 0;
let examAnswers = [];
let examPageTemplate = null;
let isAdmin = localStorage.getItem('isAdmin') === 'true' || false;

document.addEventListener('DOMContentLoaded', function() {
    const pledgeCheckbox = document.getElementById('pledgeCheckbox');
    const pledgeSubmitBtn = document.getElementById('pledgeSubmitBtn');
    if (pledgeCheckbox && pledgeSubmitBtn) {
        pledgeCheckbox.addEventListener('change', function() {
            pledgeSubmitBtn.disabled = !pledgeCheckbox.checked;
        });
    }
});

// =============== PAGE MANAGEMENT ===============
// يعرض صفحة وحدة ويخفي الباقي (الموقع صفحة واحدة)
function showPage(pageId) {
    // Hide all pages
    document.querySelectorAll('.page').forEach(page => {
        page.classList.remove('active');
    });
    
    // Show selected page
    const selectedPage = document.getElementById(pageId);
    if (selectedPage) {
        selectedPage.classList.add('active');
    }
    
    // Update navbar based on user state
    updateNavbar();
}

// يبدّل بين أقسام لوحة الموظف
function showSection(sectionId) {
    document.querySelectorAll('.section').forEach(section => {
        section.classList.add('hidden');
    });
    
    const selectedSection = document.getElementById(sectionId);
    if (selectedSection) {
        selectedSection.classList.remove('hidden');
    }
    
    if (sectionId === 'results') {
        loadUserResults();
    }
}

// يغيّر القائمة العلوية حسب حالة الدخول
function updateNavbar() {
    const navMenu = document.getElementById('navMenu');
    
    if (currentUser) {
        navMenu.innerHTML = `
            <li><a href="#dashboard" onclick="showPage('dashboard')">Dashboard</a></li>
            <li id="adminLink" style="display:${isAdmin ? 'block' : 'none'};"><a href="#" onclick="showAdminPanel()">Admin</a></li>
            <li><a href="#" onclick="logout()">Logout</a></li>
        `;
    } else {
        navMenu.innerHTML = `
            <li><a href="#home" onclick="showPage('home')">Home</a></li>
            <li><a href="#login" onclick="showPage('login')">Login</a></li>
            <li><a href="#register" onclick="showPage('register')">Register</a></li>
            <li><a href="#admin" onclick="showPage('admin')">Admin</a></li>
        `;
    }
}

// =============== AUTHENTICATION ===============
// يرسل بيانات التسجيل للسيرفر بعد فحص قوة كلمة المرور
function handleRegister(event) {
    event.preventDefault();
    
    const username = document.getElementById('regUsername').value;
    const password = document.getElementById('regPassword').value;
    
    if (!username || !password) {
        alert('Please fill all fields');
        return;
    }
    
    if (password.length < 8 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9\s]/.test(password)) {
        alert('Password must be at least 8 characters and include letters, numbers and symbols');
        return;
    }

    fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            currentUser = { username };
            localStorage.setItem('currentUser', JSON.stringify(currentUser));

            const userDisplay = document.getElementById('userDisplay');
            if (userDisplay) {
                userDisplay.textContent = username;
            }

            document.getElementById('regUsername').value = '';
            document.getElementById('regPassword').value = '';

            if (data.needs_pledge) {
                showPage('pledge');
            } else {
                showPage('dashboard');
                updateNavbar();
            }
        } else {
            alert(data.message || 'Registration failed');
        }
    })
    .catch(err => {
        console.error('Register error:', err);
        alert('Registration error: ' + err.message);
    });
}

// يرسل بيانات الدخول ويقرر يعرض التعهد أو لوحة الموظف
function handleLogin(event) {
    event.preventDefault();
    
    const username = document.getElementById('loginUsername').value;
    const password = document.getElementById('loginPassword').value;
    
    if (!username || !password) {
        alert('Please enter username and password');
        return;
    }
    
    fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            currentUser = { username };
            localStorage.setItem('currentUser', JSON.stringify(currentUser));
            
            // تحديث العرض
            const userDisplay = document.getElementById('userDisplay');
            if (userDisplay) {
                userDisplay.textContent = username;
            }
            
            document.getElementById('loginUsername').value = '';
            document.getElementById('loginPassword').value = '';

            if (data.needs_pledge) {
                showPage('pledge');
            } else {
                showPage('dashboard');
                updateNavbar();
            }
        } else {
            alert(data.message || 'Invalid credentials');
        }
    })
    .catch(err => {
        console.error('Login error:', err);
        alert('Login error: ' + err.message);
    });
}

// يرسل موافقة التعهد
function submitPledge() {
    const checkbox = document.getElementById('pledgeCheckbox');
    if (!checkbox.checked) {
        alert('Please check the box to confirm you agree to the pledge.');
        return;
    }

    fetch('/api/accept-pledge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            showPage('dashboard');
            updateNavbar();
        } else {
            alert(data.message || 'Could not save pledge. Please try logging in again.');
        }
    })
    .catch(err => {
        console.error('Pledge error:', err);
        alert('Pledge error: ' + err.message);
    });
}

// دخول الأدمن
function handleAdminLogin(event) {
    event.preventDefault();
    
    const username = document.getElementById('adminUser').value;
    const password = document.getElementById('adminPass').value;
    
    if (!username || !password) {
        alert('Please enter admin username and password');
        return;
    }
    
    console.log('Attempting admin login with:', username);
    
    fetch('/api/admin-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    })
    .then(res => {
        console.log('Response status:', res.status);
        return res.json();
    })
    .then(data => {
        console.log('Admin login response:', data);
        
        if (data.success) {
            isAdmin = true;
            localStorage.setItem('isAdmin', 'true');
            console.log('Admin login successful, isAdmin =', isAdmin);
            
            document.getElementById('adminUser').value = '';
            document.getElementById('adminPass').value = '';
            
            setTimeout(() => {
                loadAdminPanel();
            }, 500);
        } else {
            alert(data.message || 'Invalid admin credentials');
        }
    })
    .catch(err => {
        console.error('Admin login error:', err);
        alert('Admin login error: ' + err.message);
    });
}

// تسجيل الخروج ومسح البيانات من المتصفح
function logout() {
    fetch('/api/logout', { method: 'POST' });
    currentUser = null;
    isAdmin = false;
    localStorage.removeItem('currentUser');
    localStorage.removeItem('isAdmin');
    showPage('home');
    updateNavbar();
    alert('Logged out successfully');
}

// =============== EMAIL ANALYSIS ===============
// ينظف النص قبل عرضه لمنع ثغرة XSS
function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str == null ? '' : String(str);
    return div.innerHTML;
}

// Reads a <input type="file"> as a base64 string (without the data: prefix)
// so it can be sent inside the existing JSON-based /api/check-email call.
// يحوّل المرفق لنص حتى ينبعت للسيرفر
function readFileAsBase64(fileInput) {
    return new Promise((resolve) => {
        const file = fileInput && fileInput.files && fileInput.files[0];
        if (!file) { resolve({ base64: null, filename: null }); return; }
        const reader = new FileReader();
        reader.onload = () => {
            const result = reader.result || '';
            const base64 = result.includes(',') ? result.split(',')[1] : result;
            resolve({ base64, filename: file.name });
        };
        reader.onerror = () => resolve({ base64: null, filename: null });
        reader.readAsDataURL(file);
    });
}

// يجمع بيانات الإيميل ويرسلها للفحص (الموظف)
async function analyzeEmail() {
    const sender = document.getElementById('senderEmail').value;
    const subject = document.getElementById('emailSubject').value;
    const body = document.getElementById('emailBody').value;
    const rawHeadersEl = document.getElementById('emailRawHeaders');
    const rawHeaders = rawHeadersEl ? rawHeadersEl.value : '';
    const attachmentEl = document.getElementById('emailAttachment');
    
    if (!sender || !body) {
        alert('Please enter email sender and content');
        return;
    }

    const { base64: attachmentBase64, filename: attachmentFilename } = await readFileAsBase64(attachmentEl);
    
    try {
        const response = await fetch('/api/check-email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                email: sender, body, subject,
                raw_headers: rawHeaders,
                attachment_base64: attachmentBase64,
                attachment_filename: attachmentFilename
            })
        });
        
        const analysis = await response.json();
        displayEmailAnalysis(analysis, 'emailResult');
    } catch (err) {
        console.error('Email analysis error:', err);
        alert('Error analyzing email: ' + err.message);
    }
}

// Admin's own Email Checker - same backend endpoint, separate form/result
// element IDs so it doesn't interfere with the employee tool.
// نفس الفحص من لوحة الأدمن
async function adminAnalyzeEmail() {
    const sender = document.getElementById('adminSenderEmail').value;
    const subject = document.getElementById('adminEmailSubject').value;
    const body = document.getElementById('adminEmailBody').value;
    const rawHeadersEl = document.getElementById('adminEmailRawHeaders');
    const rawHeaders = rawHeadersEl ? rawHeadersEl.value : '';
    const attachmentEl = document.getElementById('adminEmailAttachment');

    if (!sender || !body) {
        alert('Please enter email sender and content');
        return;
    }

    const { base64: attachmentBase64, filename: attachmentFilename } = await readFileAsBase64(attachmentEl);

    try {
        const response = await fetch('/api/check-email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                email: sender, body, subject,
                raw_headers: rawHeaders,
                attachment_base64: attachmentBase64,
                attachment_filename: attachmentFilename
            })
        });

        const analysis = await response.json();
        displayEmailAnalysis(analysis, 'adminEmailResult');
    } catch (err) {
        console.error('Email analysis error:', err);
        alert('Error analyzing email: ' + err.message);
    }
}

// نص بالإنجليزي أو العربي حسب لغة الموقع
function L(en, ar) {
    return currentLang === 'ar' ? `<span class="notranslate" translate="no">${ar}</span>` : en;
}

// صندوق "ليش؟" اللي بيظهر تحت كل نتيجة
function why(text) {
    return `<p style="color:#ccc; margin-top:0.5rem; border-top:1px dashed #555; padding-top:0.5rem;"><strong>${L('Why?', 'ليش؟')}</strong> ${text}</p>`;
}

// يبني شرح كل قسم + تفصيل من وين إجت النقاط
function explainReport(report) {
    const otx = report.api_1_otx || {};
    const vt = report.api_2_virustotal || {};
    const mx = report.api_3_mxtoolbox || {};
    const age = report.api_4_whois || {};
    const file = report.api_5_attachment || {};
    const adv = report.advanced_checks || {};
    const pat = report.pattern_analysis || {};
    const points = [];
    const add = (p, en, ar) => { if (p > 0) points.push(`<li><strong>+${p}</strong> ${L(en, ar)}</li>`); };
    const out = {};

    const otxPoints = (otx.risk_assessment || {}).risk_points || 0;
    add(otxPoints, 'Sender domain appears in threat intelligence data', 'دومين المرسل ظاهر بقواعد بيانات التهديدات');
    out.otx = otx.status !== 'completed'
        ? why(L('This check did not finish, so it tells us nothing either way.', 'الفحص ما اكتمل، فما بنقدر نحكم منه لا سلباً ولا إيجاباً.'))
        : why(otxPoints
            ? L('Security researchers have reported this domain. Treat the email with suspicion.', 'باحثين أمنيين بلّغوا عن هاد الدومين، فتعامل مع الإيميل بحذر.')
            : L('No researcher report adds risk. A brand new attack domain can still look clean here.', 'ما في بلاغات بتزيد الخطورة، بس دومين الهجوم الجديد ممكن يطلع نظيف.'));

    const items = vt.urls_analysis || [];
    items.forEach(i => {
        add(i.verdict === 'MALICIOUS' ? 40 : i.verdict === 'SUSPICIOUS' ? 20 : 0,
            'A link was flagged by security vendors', 'رابط صنّفته محركات الحماية كخطر أو مشبوه');
    });
    const has = v => items.some(i => i.verdict === v);
    out.links = why(!items.length
        ? L('No link was found in the text you pasted.', 'ما في رابط بالنص اللي لصقته.')
        : has('MALICIOUS') ? L('Several security engines know a link as malicious. Opening it may steal your password or infect your device.', 'أكثر من محرك حماية بيعرف الرابط كخبيث. فتحه ممكن يسرق كلمة مرورك أو يصيب جهازك.')
        : has('SUSPICIOUS') ? L('At least one engine is worried about a link. Do not open it before asking IT.', 'محرك واحد على الأقل شاكك برابط. ما تفتحه قبل ما تسأل الـ IT.')
        : has('NOT_CHECKED') ? L('Some links were not checked. Unchecked does not mean safe.', 'في روابط ما انفحصت، وعدم الفحص ما يعني إنها آمنة.')
        : L('No engine flagged the links. This lowers the risk but does not guarantee safety.', 'ولا محرك أشّر على الروابط. هاد بيقلل الخطر بس ما بيضمن الأمان.'));

    const checks = Object.values(mx.checks || {});
    checks.forEach(c => add(c.risk_points || 0, c.interpretation, `مشكلة بسجل ${c.check}`));
    out.auth = why(mx.status !== 'completed'
        ? L('Some DNS records could not be verified, so no points were added for them.', 'بعض السجلات ما قدرنا نتحقق منها، فما أضفنا نقاط عليها.')
        : checks.some(c => c.risk_points)
            ? L('SPF, DMARC and MX help prove a domain is set up properly. A missing or weak record makes forging easier, but alone it does not prove phishing.', 'سجلات SPF وDMARC وMX بتدل إن الدومين مضبوط. غيابها أو ضعفها بيسهّل التزوير، بس لحاله ما بيثبت إنه تصيّد.')
            : L('The domain has the needed email protection records, or this message passed verification.', 'سجلات الحماية موجودة، أو الرسالة نفسها نجحت بالتحقق.'));

    const agePoints = (age.risk_assessment || {}).risk_points || 0;
    add(agePoints, 'Domain is new or its age is unknown', 'الدومين جديد أو عمره غير معروف');
    out.age = why(age.status === 'error'
        ? L('The registration date could not be read.', 'ما قدرنا نقرأ تاريخ تسجيل الدومين.')
        : agePoints
            ? L('Attackers often register domains just before an attack, so a new domain is a warning sign.', 'المهاجمين غالباً بيسجلوا الدومين قبل الهجوم بفترة قصيرة، فالدومين الجديد علامة تحذير.')
            : L('The domain has existed for a while. Old domains can still be hacked and misused.', 'الدومين موجود من فترة، بس حتى القديم ممكن ينخترق ويُساء استخدامه.'));

    const found = pat.patterns_found || {};
    const words = [].concat(found.urgency_keywords || [], found.generic_greetings || [], found.grammar_errors || []);
    add(pat.risk_points || 0, 'Suspicious wording in the message', 'صياغة مشبوهة بنص الرسالة');
    out.content = why(words.length
        ? `${L('These phrases are common in phishing, which pushes you to act without thinking:', 'هاي العبارات شائعة بالتصيّد اللي بيستعجلك عشان ما تفكر:')} ${escapeHtml(words.join(', '))}`
        : L('None of the listed urgency phrases, generic greetings or spelling mistakes were found (English list only).', 'ما لقينا عبارات استعجال أو تحية عامة أو أخطاء إملائية من القائمة (القائمة إنجليزية بس).'));

    add((adv.typosquatting || {}).risk_points || 0, 'Domain imitates a known brand', 'الدومين بيقلّد شركة معروفة');
    add((adv.homograph || {}).risk_points || 0, 'Domain uses lookalike letters', 'الدومين فيه حروف شبيهة من لغة ثانية');
    add((adv.display_name_spoofing || {}).risk_points || 0, 'Sender name does not match its domain', 'اسم المرسل ما بيطابق الدومين');
    add((adv.auth_failures || []).length * 15, 'The message failed sender authentication', 'الرسالة فشلت بالتحقق من المرسل');
    add((adv.reply_to_mismatch || {}).is_suspicious ? 20 : 0, 'Replies go to a different domain', 'الرد بيروح لدومين مختلف');
    const flagged = (adv.typosquatting || {}).is_suspicious || (adv.homograph || {}).is_suspicious ||
        (adv.display_name_spoofing || {}).is_suspicious || (adv.reply_to_mismatch || {}).is_suspicious ||
        (adv.auth_failures || []).length;
    out.advanced = why(flagged
        ? L('These are direct signs that someone may be pretending to be another sender.', 'هاي علامات مباشرة إنه حدا ممكن يكون منتحل شخصية مرسل ثاني.')
        : L('No sign of imitation was found by these rules.', 'ما لقينا علامات انتحال حسب هاي القواعد.'));

    add(file.risk_points || 0, 'The attachment is dangerous or unknown', 'المرفق خطير أو غير معروف');
    out.file = why(file.risk_points
        ? L('Attachments are a common way to deliver malware. Do not open it.', 'المرفقات طريقة شائعة لنشر البرمجيات الخبيثة، فلا تفتحه.')
        : L('The result depends on whether security engines know this exact file.', 'النتيجة بتعتمد على معرفة محركات الحماية بهاد الملف بالذات.'));

    out.score = why((points.length
        ? `<ul style="margin-left:20px;">${points.join('')}</ul>`
        : (report.overall_assessment.incomplete_checks || []).length
            ? L('The completed checks added no points. Some checks did not complete.', 'الفحوصات اللي اكتملت ما أضافت نقاط، بس في فحوصات ما اكتملت.')
            : L('The checks ran and none of them added points.', 'الفحوصات اشتغلت وما أضاف أي واحد منها نقاط.')) +
        `<br>${L('Levels: 0-14 LOW, 15-29 MEDIUM, 30-49 HIGH, 50-100 CRITICAL.', 'المستويات: 0-14 منخفض، 15-29 متوسط، 30-49 مرتفع، 50-100 حرج.')}`);
    return out;
}

// يعرض تقرير الفحص على الشاشة
function displayEmailAnalysis(report, resultBoxId) {
    const resultBox = document.getElementById(resultBoxId || 'emailResult');

    if (!report || !report.overall_assessment) {
        resultBox.innerHTML = `<p style="color:#ff4444;">Error: unexpected response from server. ${escapeHtml(report && report.message ? report.message : '')}</p>`;
        resultBox.classList.remove('hidden');
        return;
    }

    const reasons = explainReport(report);
    const assessment = report.overall_assessment;
    const riskLevel = assessment.risk_level || 'UNKNOWN';
    const riskScore = assessment.risk_score ?? 0;
    const riskClass = `risk-${riskLevel.toLowerCase()}`;

    let recommendationsHTML = '';
    if (report.recommendations && report.recommendations.length > 0) {
        recommendationsHTML = '<ul style="margin-left: 20px;">';
        report.recommendations.forEach(rec => {
            recommendationsHTML += `<li>${rec}</li>`;
        });
        recommendationsHTML += '</ul>';
    } else {
        recommendationsHTML = `<p>No specific recommendations</p>`;
    }

    const emailInfo = report.email_info || {};
    const otx = report.api_1_otx || {};
    const vt = report.api_2_virustotal || {};
    const mxt = report.api_3_mxtoolbox || {};
    const whoisInfo = report.api_4_whois || {};
    const attachment = report.api_5_attachment || {};
    const adv = report.advanced_checks || {};
    const patterns = report.pattern_analysis || {};

    // ---- Advanced spoofing detection: typosquatting, homograph, display-name
    // spoofing, and (if raw headers were pasted) real Authentication-Results /
    // Reply-To mismatch. These work even on a domain no threat database has
    // ever seen before. ----
    const advLines = [];
    const typo = adv.typosquatting || {};
    if (typo.is_suspicious) {
        advLines.push(`<li style="color:#ff4444;"><strong>Lookalike domain:</strong> resembles known brand "${escapeHtml(typo.matched_brand)}"</li>`);
    }
    const homograph = adv.homograph || {};
    if (homograph.is_suspicious) {
        advLines.push(`<li style="color:#ff4444;"><strong>Homograph attack:</strong> lookalike characters from: ${(homograph.scripts_found || []).map(escapeHtml).join(', ')}</li>`);
    }
    const dnSpoof = adv.display_name_spoofing || {};
    if (dnSpoof.is_suspicious) {
        advLines.push(`<li style="color:#ff4444;"><strong>Display name spoofing:</strong> claims to be "${escapeHtml(dnSpoof.claimed_brand)}" but the domain doesn't match</li>`);
    }
    const replyMismatch = adv.reply_to_mismatch || {};
    if (replyMismatch.is_suspicious) {
        advLines.push(`<li style="color:#ff4444;"><strong>Reply-To mismatch:</strong> replies go to "${escapeHtml(replyMismatch.reply_to_domain)}" instead of "${escapeHtml(replyMismatch.sender_domain)}"</li>`);
    }
    (adv.auth_failures || []).forEach(f => {
        advLines.push(`<li style="color:#ff4444;"><strong>Header authentication:</strong> ${escapeHtml(f)}</li>`);
    });
    const headers = adv.headers || {};
    const advNote = !headers.provided
        ? '<p style="color:#aaa; margin-top:0.5rem;">No raw headers pasted - real Authentication-Results/Reply-To checks were skipped.</p>'
        : `<p style="color:#aaa; margin-top:0.5rem;">From headers: SPF=${escapeHtml(headers.auth_results.spf || 'not found')}, DKIM=${escapeHtml(headers.auth_results.dkim || 'not found')}, DMARC=${escapeHtml(headers.auth_results.dmarc || 'not found')}.</p>`;

    let advancedHTML = `
        <div class="result-detail">
            <strong>Advanced Spoofing Detection:</strong>
            ${advLines.length ? `<ul style="margin-left: 20px;">${advLines.join('')}</ul>` : '<p>No lookalike-domain, display-name, or header authentication red flags found.</p>'}
            ${advNote}
            ${reasons.advanced}
        </div>
    `;

    // ---- Attachment scan ----
    let attachmentHTML = '';
    if (attachment.status && attachment.status !== 'no_attachment') {
        const f = attachment.findings || {};
        let line = '';
        if (attachment.status === 'not_configured') {
            line = `Skipped - ${escapeHtml(attachment.error)}`;
        } else if (attachment.status === 'error') {
            line = `Check failed - ${escapeHtml(attachment.error)}`;
        } else {
            line = `${escapeHtml(f.verdict || attachment.status)} (${escapeHtml(String(f.size_bytes || 0))} bytes, SHA256: ${escapeHtml((f.sha256 || '').slice(0, 16))}...)`;
        }
        attachmentHTML = `
        <div class="result-detail">
            <strong>Attachment (${escapeHtml(attachment.filename || 'file')}):</strong> ${line}
            ${reasons.file}
        </div>`;
    }

    const verdicts = {
        MALICIOUS: ['#ff4444', 'MALICIOUS - do not open'],
        SUSPICIOUS: ['#ffaa00', 'SUSPICIOUS - do not open'],
        NO_DETECTIONS: ['#00ff88', 'No detections (not a guarantee)'],
        NOT_CHECKED: ['#aaaaaa', 'NOT CHECKED - do not treat as safe']
    };
    const linksHTML = (vt.urls_analysis || []).map(item => {
        const [color, label] = verdicts[item.verdict] || verdicts.NOT_CHECKED;
        const detail = item.verdict === 'NOT_CHECKED'
            ? item.reason || ''
            : `${item.malicious_vendors} malicious, ${item.suspicious_vendors} suspicious of ${item.total_vendors} vendors`;
        return `<li style="word-break:break-all;">${escapeHtml(item.url)}<br>
            <strong style="color:${color};">${label}</strong> - ${escapeHtml(detail)}</li>`;
    }).join('');

    const authHTML = Object.values(mxt.checks || {})
        .map(c => `<li>${escapeHtml(c.interpretation)}</li>`).join('');

    const incomplete = assessment.incomplete_checks || [];

    resultBox.innerHTML = `
        <h4>Comprehensive Email Security Report</h4>
        <div class="result-detail">
            <strong>Risk Level:</strong> <span class="${riskClass}">${riskLevel}</span>
            (${riskScore}/100)
            ${reasons.score}
        </div>
        <div class="result-detail">
            <strong>Decision:</strong> ${assessment.decision || ''}
        </div>
        <div class="result-detail">
            <strong>Summary:</strong> ${assessment.summary || ''}
        </div>
        ${incomplete.length ? `<div class="result-detail" style="color:#ffaa00;">
            <strong>Not completed:</strong> ${escapeHtml(incomplete.join(', '))}
        </div>` : ''}
        <div class="result-detail">
            <strong>Sender:</strong> ${escapeHtml(emailInfo.full_email || 'N/A')} (Domain: ${escapeHtml(emailInfo.domain || 'N/A')})
        </div>
        <div class="result-detail">
            <strong>OTX AlienVault:</strong> ${otx.status || 'N/A'}
            ${otx.findings ? ' - ' + escapeHtml(otx.findings.reputation_interpretation || '') : ''}
            ${reasons.otx}
        </div>
        <div class="result-detail">
            <strong>VirusTotal:</strong> ${vt.status || 'N/A'}
            ${vt.urls_found !== undefined ? ' - URLs found: ' + vt.urls_found : ''}
            ${linksHTML ? `<ul style="margin-left: 20px;">${linksHTML}</ul>` : ''}
            ${reasons.links}
        </div>
        <div class="result-detail">
            <strong>Email Authentication (MXToolbox):</strong> ${mxt.status || 'N/A'}
            ${mxt.email_health_score !== undefined ? ' - Health Score: ' + mxt.email_health_score + '/100' : ''}
            ${authHTML ? `<ul style="margin-left: 20px;">${authHTML}</ul>` : ''}
            ${reasons.auth}
        </div>
        <div class="result-detail">
            <strong>Domain Age (WHOIS):</strong> ${whoisInfo.status || 'N/A'}
            ${whoisInfo.findings && whoisInfo.findings.age_days !== undefined ? ' - ' + whoisInfo.findings.age_days + ' days old' : ''}
            ${reasons.age}
        </div>
        <div class="result-detail">
            <strong>Content Patterns:</strong> ${patterns.severity || 'N/A'}
            ${reasons.content}
        </div>
        ${advancedHTML}
        ${attachmentHTML}
        <div class="result-detail">
            <strong>Recommendations:</strong>
            ${recommendationsHTML}
        </div>
    `;

    resultBox.classList.remove('hidden');
}

// =============== TRAINING ===============
// يعرض محتوى وحدة تدريبية
function showTrainingModule(moduleId) {
    const module = trainingModules[moduleId];
    const trainingModule = document.getElementById('trainingModule');
    document.getElementById('scenariosContainer').classList.add('hidden');
    
    if (module) {
        trainingModule.innerHTML = `
            <h4>${module.title}</h4>
            ${module.content}
            <button onclick="document.getElementById('trainingModule').classList.add('hidden')" class="btn btn-danger" style="margin-top: 1rem;">Close Module</button>
        `;
        trainingModule.classList.remove('hidden');
    }
}

// يعرض السيناريوهات التدريبية
function showSpoofingScenarios() {
    document.getElementById('trainingModule').classList.add('hidden');
    const scenariosContainer = document.getElementById('scenariosContainer');
    
    let scenariosHTML = `
        <h4>📧 Email Spoofing Training Scenarios (50 Cases)</h4>
        <p><strong>Learn from real-world examples. Each scenario explains why it's spoofing or legitimate.</strong></p>
        <div style="max-height: 600px; overflow-y: auto;">
    `;
    
    trainingScenarios.forEach((scenario, index) => {
        const statusColor = scenario.spoofing ? '#ff4444' : '#00ff88';
        const statusText = scenario.spoofing ? '🚨 SPOOFED' : '✅ LEGITIMATE';
        
        scenariosHTML += `
            <div class="scenario-box" style="border-left-color: ${statusColor}; margin: 1rem 0;">
                <h5 style="color: ${statusColor};">Case ${index + 1}: ${statusText}</h5>
                <p><strong>Scenario:</strong> ${scenario.scenario}</p>
                <p><strong>Analysis:</strong> ${scenario.analysis}</p>
                <p><strong>What to look for:</strong> ${scenario.redFlags}</p>
            </div>
        `;
    });
    
    scenariosHTML += `
        </div>
        <button onclick="document.getElementById('scenariosContainer').classList.add('hidden')" class="btn btn-danger" style="margin-top: 1rem;">Close Scenarios</button>
    `;
    
    scenariosContainer.innerHTML = scenariosHTML;
    scenariosContainer.classList.remove('hidden');
}

// =============== EXAMS ===============
// يبدأ الامتحان من جديد (أول مرة أو إعادة)
function startExam(level) {
    if (!currentUser) {
        alert('Please login to take exams');
        showPage('login');
        return;
    }
    
    if (level === 'spoofing') {
        currentExamQuestions = emailSpoofingQuestions;
        currentExamType = 'Email Spoofing';
    } else {
        currentExamQuestions = examQuestions[level];
        currentExamType = 'General Exam';
    }
    
    // نرجّع صفحة الامتحان لشكلها الأصلي لأنه شاشة النتيجة بتستبدل محتواها
    const examPage = document.getElementById('exam-page');
    if (examPageTemplate === null) {
        examPageTemplate = examPage.innerHTML;
    } else {
        examPage.innerHTML = examPageTemplate;
    }

    currentExamLevel = level;
    currentQuestionIndex = 0;
    examAnswers = [];
    
    showPage('exam-page');
    loadQuestion();
}

// خروج من الامتحان بدون حفظ مع إمكانية الإعادة
function exitExam() {
    if (!confirm('Leave the exam? Your answers will not be saved. You can retake it later.')) return;
    examAnswers = [];
    showPage('dashboard');
    showSection('exams');
}

// يعرض السؤال الحالي وشريط التقدم
function loadQuestion() {
    if (currentQuestionIndex >= currentExamQuestions.length) {
        finishExam();
        return;
    }
    
    const question = currentExamQuestions[currentQuestionIndex];
    document.getElementById('examTitle').textContent = `${currentExamType} - ${currentExamLevel.toUpperCase()}`;
    document.getElementById('questionCounter').textContent = `${currentQuestionIndex + 1} of ${currentExamQuestions.length}`;
    
    // Update progress bar
    const progress = ((currentQuestionIndex + 1) / currentExamQuestions.length) * 100;
    document.getElementById('progressFill').style.width = progress + '%';
    
    document.getElementById('questionText').textContent = question.scenario || question.question;
    
    const answersContainer = document.getElementById('answersContainer');
    answersContainer.innerHTML = '';
    
    question.options.forEach((option, index) => {
        const div = document.createElement('div');
        div.className = 'answer-option';
        div.innerHTML = `
            <div class="answer-radio"></div>
            <span>${option}</span>
        `;
        div.onclick = () => selectAnswer(index);
        answersContainer.appendChild(div);
    });
}

// يحفظ الإجابة المختارة
function selectAnswer(index) {
    document.querySelectorAll('.answer-option').forEach((option, i) => {
        option.classList.toggle('selected', i === index);
    });
    examAnswers[currentQuestionIndex] = index;
}

// ينتقل للسؤال التالي بعد التأكد من الإجابة
function nextQuestion() {
    if (examAnswers[currentQuestionIndex] === undefined) {
        alert('Please select an answer');
        return;
    }
    currentQuestionIndex++;
    loadQuestion();
}

// يحسب العلامة (النجاح من 60%)
function finishExam() {
    let score = 0;
    currentExamQuestions.forEach((question, index) => {
        if (examAnswers[index] === question.correct) {
            score++;
        }
    });
    
    const percentage = Math.round((score / currentExamQuestions.length) * 100);
    const passed = percentage >= 60;
    
    saveExamResult({
        type: currentExamType,
        level: currentExamLevel,
        score: score,
        total: currentExamQuestions.length,
        percentage: percentage,
        passed: passed
    });
    
    showExamResult(score, currentExamQuestions.length, percentage, passed);
}

// يرسل النتيجة للسيرفر
function saveExamResult(result) {
    if (!currentUser) return;
    
    fetch('/api/save-exam-result', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(result)
    })
    .then(res => res.json())
    .then(data => {
        console.log('Exam result saved:', data);
    })
    .catch(err => console.error('Save exam error:', err));
}

// يعرض النتيجة وزر الإعادة
function showExamResult(score, total, percentage, passed) {
    const status = passed ? 'PASSED ✓' : 'FAILED ✗';
    const statusColor = passed ? 'var(--success)' : 'var(--danger)';
    
    const examPage = document.getElementById('exam-page');
    
    examPage.innerHTML = `
        <div class="exam-container">
            <div class="exam-header">
                <h2>Exam Complete</h2>
            </div>
            <div class="exam-content">
                <h3 style="color: ${statusColor}; font-size: 2rem; margin: 2rem 0;">${status}</h3>
                <div class="result-detail">
                    <strong>Your Score:</strong> ${score} out of ${total} (${percentage}%)
                </div>
                <div class="result-detail">
                    <strong>Level:</strong> ${currentExamLevel.toUpperCase()}
                </div>
                <div class="result-detail">
                    <strong>Exam Type:</strong> ${currentExamType}
                </div>
                <button onclick="startExam(currentExamLevel)" class="btn btn-primary" style="margin-top: 2rem;">Retake Exam</button>
                <button onclick="showPage('dashboard'); showSection('exams')" class="btn btn-primary" style="margin-top: 2rem;">Back to Dashboard</button>
            </div>
        </div>
    `;
}

// =============== RESULTS ===============
// يجيب نتائج الموظف السابقة
function loadUserResults() {
    if (!currentUser) {
        alert('Please login to view results');
        return;
    }
    
    fetch('/api/get-user-results')
    .then(res => res.json())
    .then(results => {
        const resultsList = document.getElementById('resultsList');
        
        if (results.length === 0) {
            resultsList.innerHTML = '<p>No exam results yet. Take an exam to see your results here.</p>';
            return;
        }
        
        resultsList.innerHTML = results.map(result => `
            <div class="result-item">
                <p><strong>Exam:</strong> ${escapeHtml(result.exam_type)}</p>
                <p><strong>Level:</strong> ${escapeHtml(result.level)}</p>
                <p><strong>Score:</strong> ${escapeHtml(result.score)}/${escapeHtml(result.total)}</p>
                <p><strong>Date:</strong> ${new Date(result.created_at).toLocaleDateString()}</p>
            </div>
        `).join('');
    })
    .catch(err => {
        console.error('Load results error:', err);
        alert('Error loading results: ' + err.message);
    });
}

// =============== ADMIN PANEL ===============
// يعبّي جداول لوحة الأدمن
function loadAdminPanel() {
    console.log('Loading admin panel, isAdmin =', isAdmin);
    
    if (!isAdmin) {
        console.log('Not admin, showing admin login page');
        showPage('admin');
        return;
    }
    
    // Load dashboard data
    fetch('/api/admin/dashboard')
    .then(res => {
        if (!res.ok) throw new Error('Admin dashboard error: ' + res.status);
        return res.json();
    })
    .then(data => {
        console.log('Admin dashboard data:', data);
        document.getElementById('totalUsers').textContent = data.total_users || 0;

        const pledgedEl = document.getElementById('pledgedUsers');
        if (pledgedEl) {
            pledgedEl.textContent = data.pledged_users || 0;
        }

        // جدول المستخدمين وحالة التعهد
        const usersTbody = document.getElementById('usersTableBody');
        if (usersTbody) {
            if (data.users && data.users.length > 0) {
                usersTbody.innerHTML = data.users.map(u => `
                    <tr>
                        <td>${escapeHtml(u.username || 'N/A')}</td>
                        <td>${u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}</td>
                        <td style="color:${u.pledge_accepted ? '#00ff88' : '#ff4444'}; font-weight:bold;">
                            ${u.pledge_accepted ? '✔ Accepted' : '✘ Not Accepted'}
                        </td>
                        <td>${u.pledge_accepted_at ? new Date(u.pledge_accepted_at).toLocaleDateString() : '-'}</td>
                    </tr>
                `).join('');
            } else {
                usersTbody.innerHTML = '<tr><td colspan="4">No users yet</td></tr>';
            }
        }

        // جدول فحوصات الإيميل لكل موظف
        const checksTbody = document.getElementById('emailChecksTableBody');
        if (checksTbody) {
            if (data.email_checks && data.email_checks.length > 0) {
                checksTbody.innerHTML = data.email_checks.map(c => `
                    <tr>
                        <td>${escapeHtml(c.username || 'N/A')}</td>
                        <td>${escapeHtml(c.sender || 'N/A')}</td>
                        <td>${escapeHtml(c.risk_level || 'N/A')}</td>
                        <td>${escapeHtml(c.risk_score ?? 'N/A')}</td>
                        <td>${c.created_at ? new Date(c.created_at).toLocaleDateString() : 'N/A'}</td>
                    </tr>
                `).join('');
            } else {
                checksTbody.innerHTML = '<tr><td colspan="5">No email checks yet</td></tr>';
            }
        }

        const tbody = document.getElementById('resultsTableBody');
        if (data.results && data.results.length > 0) {
            tbody.innerHTML = data.results.map(result => `
                <tr>
                    <td>${escapeHtml(result.username || 'N/A')}</td>
                    <td>${escapeHtml(result.exam_type || 'N/A')}</td>
                    <td>${escapeHtml(result.level || 'N/A')}</td>
                    <td>${escapeHtml(result.score)}/${escapeHtml(result.total)}</td>
                    <td>${new Date(result.created_at).toLocaleDateString()}</td>
                </tr>
            `).join('');
        } else {
            tbody.innerHTML = '<tr><td colspan="5">No exam results yet</td></tr>';
        }
    })
    .catch(err => {
        console.error('Admin panel error:', err);
    });
    
    // Load exams for admin view
    loadAdminExams();
    
    // Load training for admin view
    loadAdminTraining();
    
    showPage('admin-dashboard');
}

// يبدّل تبويبات الأدمن
function switchAdminTab(tab) {
    // Hide all tabs
    document.querySelectorAll('.admin-tab-content').forEach(el => el.style.display = 'none');
    document.querySelectorAll('.admin-tab-btn').forEach(btn => btn.style.color = '#fff');
    
    // Show selected tab
    const tabElement = document.getElementById(`tab-${tab}`);
    if (tabElement) {
        tabElement.style.display = 'block';
    }
    
    // Update button style
    event.target.style.color = '#00ff88';
}

// يعرض بطاقات الامتحانات للأدمن
function loadAdminExams() {
    const container = document.getElementById('adminExamsContainer');
    if (!container) return;
    
    let examsHTML = '';
    
    // Generate exams
    const examLevels = [
        { name: 'Beginner', level: 'beginner', questions: 30 },
        { name: 'Easy', level: 'easy', questions: 30 },
        { name: 'Medium', level: 'medium', questions: 30 },
        { name: 'Hard', level: 'hard', questions: 30 },
        { name: 'Advanced', level: 'advanced', questions: 30 },
        { name: 'Email Spoofing', level: 'spoofing', questions: 50 }
    ];
    
    examLevels.forEach(exam => {
        examsHTML += `
            <div class="exam-card" style="background: #222; border: 2px solid #ff4444; padding: 1.5rem; border-radius: 8px; cursor: pointer;" onclick="alert('Exam: ${exam.name}\\n\\n${exam.questions} Questions\\n\\nPass Score: 60%')">
                <h4 style="color: #00ff88; margin-bottom: 0.5rem;">📝 ${exam.name}</h4>
                <p style="color: #999; margin: 0.5rem 0;">Questions: ${exam.questions}</p>
                <p style="color: #999; margin: 0.5rem 0;">Level: <span style="color: #ff4444;">${exam.level}</span></p>
                <p style="color: #00ff88; margin: 1rem 0; font-weight: bold;">✓ View Results</p>
            </div>
        `;
    });
    
    container.innerHTML = examsHTML;
}

// يعرض بطاقات التدريب للأدمن
function loadAdminTraining() {
    const container = document.getElementById('adminTrainingContainer');
    if (!container) return;
    
    let trainingHTML = '';
    
    // Training modules
    const modules = [
        { icon: '🔐', name: 'CIA Triad', desc: 'Confidentiality, Integrity, Availability' },
        { icon: '🌐', name: 'Network Security', desc: 'Protocols & Network Threats' },
        { icon: '💻', name: 'Operating Systems', desc: 'OS Security Concepts' },
        { icon: '📧', name: 'Email Security', desc: 'Spoofing & Phishing Detection' },
        { icon: '🔍', name: 'What the Tool Checks', desc: 'SPF, DKIM, DMARC, WHOIS and more' },
        { icon: '🎓', name: 'Training Scenarios', desc: '50 Real-World Cases' }
    ];
    
    modules.forEach(mod => {
        trainingHTML += `
            <div class="training-card" style="background: #222; border: 2px solid #00ff88; padding: 1.5rem; border-radius: 8px; cursor: pointer;" onclick="alert('Module: ${mod.name}\\n\\n${mod.desc}')">
                <h4 style="color: #ff4444; margin-bottom: 0.5rem;">${mod.icon} ${mod.name}</h4>
                <p style="color: #999; margin: 0.5rem 0;">${mod.desc}</p>
                <p style="color: #00ff88; margin: 1rem 0; font-weight: bold;">▶ Access Module</p>
            </div>
        `;
    });
    
    container.innerHTML = trainingHTML;
}

// يتحقق إنك أدمن قبل فتح اللوحة
function showAdminPanel() {
    console.log('showAdminPanel called, isAdmin =', isAdmin);
    
    if (isAdmin) {
        loadAdminPanel();
    } else {
        showPage('admin');
    }
}

// =============== INITIALIZATION ===============
document.addEventListener('DOMContentLoaded', () => {
    console.log('Page loaded, currentUser:', currentUser);
    console.log('isAdmin:', isAdmin);
    
    // Check if user is logged in
    if (currentUser) {
        const userDisplay = document.getElementById('userDisplay');
        if (userDisplay) {
            userDisplay.textContent = currentUser.username;
        }
    }
    
    // Set language
    const lang = localStorage.getItem('lang') || 'en';
    changeLanguage(lang);
    
    // Show home page by default
    if (!currentUser && !isAdmin) {
        showPage('home');
    } else if (currentUser) {
        showPage('dashboard');
    } else if (isAdmin) {
        loadAdminPanel();
    }
    
    updateNavbar();
});

// Shuffle function for randomizing answers (optional)
// خلط الخيارات (دالة اختيارية غير مستخدمة حالياً)
function shuffleAnswers(questions) {
    return questions.map(q => ({
        ...q,
        options: q.options.sort(() => Math.random() - 0.5)
    }));
}

// Helper function for language
// يجيب النص المترجم حسب اللغة
function t(key) {
    if (typeof translations === 'undefined') {
        return key;
    }
    return translations[currentLang] && translations[currentLang][key] ? translations[currentLang][key] : key;
}

// Drives the hidden Google Translate widget (see index.html) so the WHOLE
// page - exam questions, training text, admin tables, report output,
// anything added later - gets translated automatically instead of relying
// on hand-maintained Arabic copies of every string. Call this from inside
// changeLanguage(lang) in translations.js, e.g.:
//     function changeLanguage(lang) {
//         ...existing code...
//         driveGoogleTranslate(lang);
//     }
// يشغّل ترجمة Google المخفية للعربي
function driveGoogleTranslate(lang, attemptsLeft) {
    if (attemptsLeft === undefined) attemptsLeft = 20;
    const select = document.querySelector('select.goog-te-combo');

    if (!select) {
        if (attemptsLeft > 0) {
            setTimeout(() => driveGoogleTranslate(lang, attemptsLeft - 1), 300);
        }
        return;
    }

    const target = lang === 'ar' ? 'ar' : 'en';
    if (select.value !== target) {
        select.value = target;
        select.dispatchEvent(new Event('change'));
    }
}
