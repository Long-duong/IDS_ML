from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import sys
import os
import json
import subprocess
from datetime import datetime
from threading import Thread
import time

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables
monitoring = False
suricata_process = None
eve_log_path = '/var/log/suricata/eve.json'

# Stats
stats = {
    'total_alerts': 0,
    'critical': 0,
    'warning': 0,
    'info': 0,
    'blocked_ips': 0,
    'suricata_only': 0,      # Alerts chỉ từ Suricata
    'ml_verified': 0,        # Alerts ML xác nhận
    'ml_rejected': 0         # Alerts ML từ chối
}

blocked_ips = set()

# Load ML models (if available)
ml_available = False
ml_model = None
ml_scaler = None
ml_label_encoder = None

try:
    import joblib
    import numpy as np
    model_path = '../models'
    if os.path.exists(f'{model_path}/rf_model.pkl'):
        ml_model = joblib.load(f'{model_path}/rf_model.pkl')
        ml_scaler = joblib.load(f'{model_path}/scaler.pkl')
        ml_label_encoder = joblib.load(f'{model_path}/label_encoder.pkl')
        ml_available = True
        print("[✓] ML models loaded successfully")
        print(f"[i] ML will be used for verification of WARNING/INFO alerts")
except Exception as e:
    print(f"[!] ML models not available: {e}")
    print("[!] Running in signature-only mode")

def classify_attack_from_signature(signature, category):
    """
    Phân loại tấn công dựa trên signature và category của Suricata
    
    Args:
        signature (str): Suricata rule signature
        category (str): Suricata alert category
    
    Returns:
        str: Attack type (PortScan, DoS, DDoS, Web Attack, etc.)
    """
    sig_lower = signature.lower()
    cat_lower = category.lower()
    
    # Mapping chi tiết hơn - ưu tiên keywords rõ ràng
    attack_mappings = {
        'PortScan': ['scan', 'nmap', 'port scan', 'reconnaissance', 'probe'],
        'DoS': ['dos', 'denial of service', 'flood', 'syn flood', 'udp flood', 'icmp flood'],
        'DDoS': ['ddos', 'distributed denial'],
        'Bot': ['bot', 'botnet', 'c2', 'command and control', 'trojan'],
        'Web Attack': ['sql', 'injection', 'xss', 'cross site', 'web attack', 'http'],
        'Brute Force': ['brute', 'force', 'hydra', 'password', 'login attempt'],
        'Infiltration': ['infiltration', 'backdoor', 'unauthorized access', 'privilege'],
        'Heartbleed': ['heartbleed', 'openssl'],
    }
    
    # Tìm attack type
    for attack_type, keywords in attack_mappings.items():
        for keyword in keywords:
            if keyword in sig_lower or keyword in cat_lower:
                return attack_type
    
    return 'Unknown'

def determine_severity(attack_type, signature, suricata_severity):
    """
    Xác định mức độ nghiêm trọng
    
    LOGIC MỚI:
    - Ưu tiên Suricata severity (1=critical, 2=warning, 3=info)
    - Nếu Suricata không rõ ràng → phân tích thêm
    
    Args:
        attack_type (str): Loại tấn công đã phân loại
        signature (str): Suricata signature
        suricata_severity (int): Severity từ Suricata (1-3)
    
    Returns:
        str: 'critical', 'warning', hoặc 'info'
    """
    sig_lower = signature.lower()
    
    # ===== PRIORITY 1: Suricata severity =====
    if suricata_severity == 1:
        return 'critical'
    elif suricata_severity == 2:
        return 'warning'
    # suricata_severity == 3 → tiếp tục phân tích
    
    # ===== PRIORITY 2: Attack type analysis =====
    # Critical attacks - nguy hiểm cao, cần block ngay
    critical_attacks = ['DDoS', 'DoS', 'Heartbleed', 'Infiltration']
    critical_keywords = ['critical', 'severe', 'exploit', 'shellcode', 'malware']
    
    if attack_type in critical_attacks:
        return 'critical'
    
    for keyword in critical_keywords:
        if keyword in sig_lower:
            return 'critical'
    
    # Warning attacks - cần cảnh báo nhưng chưa chắc nguy hiểm
    warning_attacks = ['PortScan', 'Brute Force', 'Web Attack', 'Bot']
    warning_keywords = ['suspicious', 'potential', 'anomaly', 'attempted']
    
    if attack_type in warning_attacks:
        return 'warning'
    
    for keyword in warning_keywords:
        if keyword in sig_lower:
            return 'warning'
    
    # Default: info
    return 'info'

def detect_tool(attack_type, signature):
    """
    Phát hiện công cụ tấn công từ signature
    
    Args:
        attack_type (str): Loại tấn công
        signature (str): Suricata signature
    
    Returns:
        str: Tên công cụ (nmap, hping3, etc.) hoặc 'Unknown'
    """
    sig_lower = signature.lower()
    
    tool_mappings = {
        'nmap': ['nmap', 'port scan'],
        'hping3': ['hping', 'flood', 'dos'],
        'LOIC': ['loic', 'ddos', 'distributed'],
        'hydra': ['hydra', 'brute'],
        'sqlmap': ['sql injection', 'sqlmap'],
        'Metasploit': ['metasploit', 'meterpreter', 'exploit'],
        'Wireshark': ['wireshark'],
        'Slowloris': ['slowloris'],
    }
    
    for tool, keywords in tool_mappings.items():
        for keyword in keywords:
            if keyword in sig_lower:
                return tool
    
    return 'Unknown'

def parse_suricata_alert(line):
    """
    Parse Suricata EVE JSON log với LOGIC MỚI
    
    LUỒNG HOẠT ĐỘNG:
    1. Parse JSON từ Suricata
    2. Signature-based classification
    3. Determine severity
    4. DECISION POINT:
       - CRITICAL → Tin tưởng Suricata 100%, KHÔNG qua ML
       - WARNING/INFO → Đưa qua ML verification (nếu có)
    5. Trả về final alert
    
    Args:
        line (str): JSON line từ eve.json
    
    Returns:
        dict: Alert object hoặc None
    """
    try:
        # ===== STEP 1: Parse JSON =====
        event = json.loads(line)
        
        # Chỉ xử lý alert events
        if event.get('event_type') != 'alert':
            return None
            
        alert_data = event.get('alert', {})
        flow_data = event.get('flow', {})
        
        # ===== STEP 2: Extract Suricata info =====
        signature = alert_data.get('signature', 'Unknown')
        category = alert_data.get('category', 'Unknown')
        suricata_severity = alert_data.get('severity', 3)  # 1=high, 2=medium, 3=low
        
        # ===== STEP 3: Signature-based classification =====
        attack_type = classify_attack_from_signature(signature, category)
        severity = determine_severity(attack_type, signature, suricata_severity)
        tool = detect_tool(attack_type, signature)
        
        # ===== STEP 4: DECISION LOGIC =====
        
        # Default values
        ml_prediction = attack_type
        ml_confidence = 0.0
        ml_verification_status = 'not_checked'  # 'not_checked', 'verified', 'rejected'
        detection_source = 'suricata'  # 'suricata', 'ml_verified', 'ml_enhanced'
        
        # ===== CRITICAL → TIN TƯỞNG SURICATA 100% =====
        if severity == 'critical':
            print(f"[SURICATA] CRITICAL alert → Trust signature-based detection")
            ml_confidence = 1.0  # 100% confidence từ Suricata
            detection_source = 'suricata'
            ml_verification_status = 'not_checked'
            stats['suricata_only'] += 1
        
        # ===== WARNING/INFO → ĐƯA QUA ML VERIFICATION =====
        else:
            if ml_available and ml_model is not None:
                try:
                    print(f"[ML] {severity.upper()} alert → Verify with ML model...")
                    
                    # Extract features từ flow data
                    features = extract_features_from_flow(flow_data, event)
                    
                    if features is not None:
                        # Scale features
                        features_scaled = ml_scaler.transform(features)
                        
                        # Predict
                        prediction = ml_model.predict(features_scaled)[0]
                        probabilities = ml_model.predict_proba(features_scaled)[0]
                        ml_confidence = float(max(probabilities))
                        
                        # Decode label
                        ml_attack = ml_label_encoder.inverse_transform([prediction])[0]
                        
                        # ===== ML VERIFICATION LOGIC =====
                        
                        # Case 1: ML cũng phát hiện attack (KHÔNG phải BENIGN)
                        if ml_attack != 'BENIGN':
                            # ML confidence cao → XÁC NHẬN alert
                            if ml_confidence > 0.75:
                                print(f"[ML] ✓ VERIFIED: {ml_attack} (conf: {ml_confidence:.2%})")
                                ml_prediction = ml_attack  # Có thể refine attack type
                                detection_source = 'ml_verified'
                                ml_verification_status = 'verified'
                                stats['ml_verified'] += 1
                                
                                # Nếu ML phát hiện nghiêm trọng hơn → Upgrade severity
                                if ml_attack in ['DDoS', 'DoS', 'Heartbleed', 'Infiltration']:
                                    if severity == 'warning':
                                        severity = 'critical'
                                        print(f"[ML] ⚠ Upgraded severity: WARNING → CRITICAL")
                            
                            # ML confidence thấp → GIỮ NGUYÊN Suricata
                            else:
                                print(f"[ML] ⚠ Low confidence ({ml_confidence:.2%}) → Keep Suricata result")
                                ml_confidence = 0.7  # Estimated confidence từ Suricata
                                detection_source = 'suricata'
                                ml_verification_status = 'low_confidence'
                                stats['suricata_only'] += 1
                        
                        # Case 2: ML nói là BENIGN → Conflict!
                        else:
                            # ML rất chắc chắn là BENIGN
                            if ml_confidence > 0.9:
                                print(f"[ML] ✗ REJECTED: ML says BENIGN (conf: {ml_confidence:.2%})")
                                # Giảm severity hoặc bỏ qua alert
                                if severity == 'warning':
                                    severity = 'info'  # Downgrade
                                    print(f"[ML] ↓ Downgraded: WARNING → INFO")
                                ml_verification_status = 'rejected'
                                detection_source = 'ml_rejected'
                                stats['ml_rejected'] += 1
                                # Có thể return None để bỏ qua alert hoàn toàn
                                # return None
                            
                            # ML không chắc → GIỮ NGUYÊN Suricata
                            else:
                                print(f"[ML] ⚠ Uncertain BENIGN ({ml_confidence:.2%}) → Keep Suricata")
                                ml_confidence = 0.7
                                detection_source = 'suricata'
                                ml_verification_status = 'uncertain'
                                stats['suricata_only'] += 1
                        
                except Exception as e:
                    print(f"[!] ML prediction error: {e}")
                    # ML lỗi → Fallback to Suricata
                    ml_confidence = 0.7
                    detection_source = 'suricata'
                    ml_verification_status = 'error'
                    stats['suricata_only'] += 1
            
            # ML không available → Dùng Suricata
            else:
                # Confidence ước lượng từ severity
                if severity == 'warning':
                    ml_confidence = 0.8
                else:  # info
                    ml_confidence = 0.6
                detection_source = 'suricata'
                ml_verification_status = 'no_ml'
                stats['suricata_only'] += 1
        
        # ===== STEP 5: Build final alert =====
        alert = {
            'timestamp': event.get('timestamp', datetime.now().isoformat()),
            'source_ip': event.get('src_ip', 'unknown'),
            'dest_ip': event.get('dest_ip', 'unknown'),
            'src_port': event.get('src_port', 0),
            'dest_port': event.get('dest_port', 0),
            'protocol': event.get('proto', 'unknown'),
            
            # Detection results
            'attack_type': ml_prediction,
            'ml_confidence': ml_confidence,
            'severity': severity,
            'tool_detected': tool,
            
            # Metadata
            'signature': signature,
            'category': category,
            'gid': alert_data.get('gid', 0),
            'sid': alert_data.get('sid', 0),
            'rev': alert_data.get('rev', 0),
            
            # New fields
            'detection_source': detection_source,  # 'suricata', 'ml_verified', 'ml_rejected'
            'ml_verification': ml_verification_status,  # 'verified', 'rejected', 'not_checked'
            'suricata_severity': suricata_severity  # Original Suricata severity
        }
        
        return alert
        
    except json.JSONDecodeError:
        return None
    except Exception as e:
        print(f"[!] Error parsing alert: {e}")
        return None

def extract_features_from_flow(flow_data, event):
    """
    Extract features từ Suricata flow data cho ML prediction
    
    HIỆN TẠI: Chỉ extract 12 features cơ bản + padding
    TODO: Extract đầy đủ 78 features từ CICIDS2017
    
    Args:
        flow_data (dict): Flow statistics từ Suricata
        event (dict): Full event data
    
    Returns:
        np.array: Feature vector (1, 78) hoặc None nếu lỗi
    """
    try:
        import numpy as np
        
        # ===== Extract raw values =====
        pkts_toserver = flow_data.get('pkts_toserver', 0)
        pkts_toclient = flow_data.get('pkts_toclient', 0)
        bytes_toserver = flow_data.get('bytes_toserver', 0)
        bytes_toclient = flow_data.get('bytes_toclient', 0)
        
        # ===== Calculate derived features =====
        total_pkts = pkts_toserver + pkts_toclient
        total_bytes = bytes_toserver + bytes_toclient
        
        # Duration calculation
        start = flow_data.get('start', '')
        end = flow_data.get('end', '')
        duration = 0
        
        if start and end:
            try:
                start_time = datetime.fromisoformat(start.replace('Z', '+00:00'))
                end_time = datetime.fromisoformat(end.replace('Z', '+00:00'))
                duration = (end_time - start_time).total_seconds()
            except:
                duration = 0
        
        # Avoid division by zero
        if duration == 0:
            duration = 0.001
        
        # Calculate rates
        pkt_rate = total_pkts / duration
        byte_rate = total_bytes / duration
        avg_pkt_size = total_bytes / total_pkts if total_pkts > 0 else 0
        
        # ===== Build feature vector =====
        # [0-11]: Actual features
        features = [
            duration,                                                    # [0]
            total_pkts,                                                 # [1]
            total_bytes,                                                # [2]
            pkt_rate,                                                   # [3]
            byte_rate,                                                  # [4]
            avg_pkt_size,                                               # [5]
            pkts_toserver,                                              # [6]
            pkts_toclient,                                              # [7]
            bytes_toserver,                                             # [8]
            bytes_toclient,                                             # [9]
            float(bytes_toserver / total_bytes if total_bytes > 0 else 0),  # [10] Fwd/Total ratio
            float(pkts_toserver / total_pkts if total_pkts > 0 else 0),    # [11] Fwd pkt ratio
        ]
        
        # [12-77]: Padding với 0 (TODO: extract thêm features)
        # Các features cần thêm:
        # - TCP flags (SYN, ACK, FIN, PSH, URG, RST)
        # - Inter-arrival time (IAT) statistics
        # - Packet length statistics (min, max, mean, std)
        # - Window size
        # - Subflow features
        # etc.
        
        target_length = 78
        if len(features) < target_length:
            features.extend([0] * (target_length - len(features)))
        else:
            features = features[:target_length]
        
        return np.array(features).reshape(1, -1)
        
    except Exception as e:
        print(f"[!] Feature extraction error: {e}")
        return None

def block_ip(ip):
    """
    Block malicious IP using iptables
    
    CHÚ Ý: Chỉ block khi severity = CRITICAL
    
    Args:
        ip (str): IP address to block
    
    Returns:
        bool: True nếu block thành công, False nếu thất bại
    """
    if ip in blocked_ips or ip == 'unknown':
        return False
    
    try:
        # Check if iptables is available
        result = subprocess.run(['which', 'iptables'], 
                              capture_output=True, text=True)
        if result.returncode != 0:
            print("[!] iptables not available")
            return False
        
        # Block the IP
        subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'], 
                      check=True, capture_output=True)
        blocked_ips.add(ip)
        print(f"[✓] Blocked IP: {ip}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[!] Failed to block IP {ip}: {e}")
        return False
    except Exception as e:
        print(f"[!] Error blocking IP: {e}")
        return False

def tail_suricata_log():
    """
    Monitor Suricata EVE log in real-time
    
    Chạy trong background thread, tail log file liên tục
    """
    global monitoring
    
    print(f"[+] Monitoring Suricata log: {eve_log_path}")
    
    # Check if log file exists
    if not os.path.exists(eve_log_path):
        print(f"[!] Suricata log not found: {eve_log_path}")
        print("[!] Make sure Suricata is running and logging to eve.json")
        return
    
    try:
        # Open file and go to end
        with open(eve_log_path, 'r') as f:
            # Go to end of file (chỉ đọc events mới)
            f.seek(0, 2)
            
            while monitoring:
                line = f.readline()
                
                if not line:
                    time.sleep(0.1)
                    continue
                
                # Parse alert
                alert = parse_suricata_alert(line)
                
                if alert:
                    # Update stats
                    stats['total_alerts'] += 1
                    stats[alert['severity']] += 1
                    
                    # ===== RESPONSE ACTIONS =====
                    
                    # Block IP nếu CRITICAL
                    if alert['severity'] == 'critical':
                        if block_ip(alert['source_ip']):
                            stats['blocked_ips'] += 1
                    
                    # Print to console
                    print(f"\n{'='*80}")
                    print(f"[🚨 ALERT] {alert['attack_type']} detected!")
                    print(f"{'='*80}")
                    print(f"Time: {alert['timestamp']}")
                    print(f"Source: {alert['source_ip']}:{alert['src_port']}")
                    print(f"Destination: {alert['dest_ip']}:{alert['dest_port']}")
                    print(f"Protocol: {alert['protocol']}")
                    print(f"Tool: {alert['tool_detected']}")
                    print(f"Category: {alert['category']}")
                    print(f"Signature: {alert['signature']}")
                    print(f"Severity: {alert['severity'].upper()} (Suricata: {alert['suricata_severity']})")
                    print(f"Confidence: {alert['ml_confidence']*100:.1f}%")
                    print(f"Detection Source: {alert['detection_source'].upper()}")
                    print(f"ML Verification: {alert['ml_verification'].upper()}")
                    print(f"SID: {alert['gid']}:{alert['sid']}:{alert['rev']}")
                    print(f"{'='*80}\n")
                    
                    # Emit to web interface
                    socketio.emit('new_alert', alert, namespace='/')
                    socketio.emit('stats_update', stats, namespace='/')
                    
    except Exception as e:
        print(f"[!] Error monitoring log: {e}")

def check_suricata_status():
    """
    Check if Suricata is running
    
    Returns:
        bool: True nếu Suricata đang chạy, False nếu không
    """
    try:
        # Method 1: Check using pgrep
        result = subprocess.run(['pgrep', '-x', 'suricata'], 
                              capture_output=True, text=True)
        
        if result.returncode == 0:
            return True
        
        # Method 2: Check using ps
        result = subprocess.run(['ps', 'aux'], 
                              capture_output=True, text=True)
        if 'suricata' in result.stdout:
            return True
        
        # Method 3: Check PID file
        pid_files = [
            '/var/run/suricata.pid',
            '/var/run/suricata/suricata.pid',
            '/run/suricata.pid'
        ]
        
        for pid_file in pid_files:
            if os.path.exists(pid_file):
                try:
                    with open(pid_file, 'r') as f:
                        pid = int(f.read().strip())
                    result = subprocess.run(['ps', '-p', str(pid)], 
                                         capture_output=True)
                    if result.returncode == 0:
                        return True
                except:
                    continue
        
        return False
        
    except Exception as e:
        print(f"[!] Error checking Suricata status: {e}")
        return False

# ===== FLASK ROUTES =====

@app.route('/')
def index():
    """Render main dashboard"""
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    """Get current statistics"""
    return jsonify(stats)

@app.route('/api/status')
def get_status():
    """Get system status"""
    return jsonify({
        'monitoring': monitoring,
        'suricata_running': check_suricata_status(),
        'ml_available': ml_available,
        'log_path': eve_log_path,
        'blocked_ips': len(blocked_ips)
    })

# ===== SOCKETIO EVENTS =====

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('[+] Client connected')
    emit('stats_update', stats)
    emit('status', {
        'monitoring': monitoring,
        'suricata_running': check_suricata_status()
    })

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print('[+] Client disconnected')

@socketio.on('start_monitoring')
def handle_start_monitoring():
    """Start monitoring Suricata logs"""
    global monitoring
    
    print('[+] Received start_monitoring request')
    
    # Check if Suricata is running
    if not check_suricata_status():
        print('[!] Suricata is not running!')
        emit('error', {'message': 'Suricata is not running. Please start Suricata first.'})
        emit('status', {'monitoring': False})
        return
    
    # Check if log exists
    if not os.path.exists(eve_log_path):
        print(f'[!] Log file not found: {eve_log_path}')
        emit('error', {'message': f'Suricata log not found: {eve_log_path}'})
        emit('status', {'monitoring': False})
        return
    
    if not monitoring:
        monitoring = True
        print('[✓] Monitoring started')
        
        # Start monitoring thread
        monitor_thread = Thread(target=tail_suricata_log, daemon=True)
        monitor_thread.start()
        
        emit('status', {'monitoring': True}, broadcast=True)
    else:
        print('[!] Already monitoring')
        emit('status', {'monitoring': True})

@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    """Stop monitoring"""
    global monitoring
    
    print('[+] Received stop_monitoring request')
    monitoring = False
    print('[✓] Monitoring stopped')
    
    emit('status', {'monitoring': False}, broadcast=True)

if __name__ == '__main__':
    print("\n" + "="*80)
    print("IDS HYBRID SYSTEM - Suricata (Primary) + ML (Verification)")
    print("="*80)
    
    # Check Suricata status
    if check_suricata_status():
        print("[✓] Suricata is running")
    else:
        print("[!] WARNING: Suricata is NOT running!")
        print("    Start Suricata with: sudo suricata -c /etc/suricata/suricata.yaml -i eth0")
    
    # Check log file
    if os.path.exists(eve_log_path):
        print(f"[✓] Suricata log found: {eve_log_path}")
    else:
        print(f"[!] WARNING: Suricata log not found: {eve_log_path}")
    
    # ML status
    if ml_available:
        print(f"[✓] ML models loaded - Will verify WARNING/INFO alerts")
    else:
        print("[!] ML models not available - Running signature-only mode")
    
    print(f"\n[+] DETECTION LOGIC:")
    print(f"    - CRITICAL alerts → Trust Suricata (no ML verification)")
    print(f"    - WARNING alerts → ML verification (confirm or downgrade)")
    print(f"    - INFO alerts → ML verification (confirm or reject)")
    
    print(f"\n[+] Starting web interface...")
    print(f"[+] Access at: http://localhost:5000")
    print("="*80 + "\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)
