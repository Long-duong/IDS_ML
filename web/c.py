from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import sys
import os
import json
import subprocess
from datetime import datetime, timedelta
from threading import Thread, Lock
import time
import numpy as np
import warnings
from collections import defaultdict
from queue import Queue, Empty

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
warnings.filterwarnings("ignore", category=UserWarning)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# ============================================================================
# GLOBAL CONFIGURATION
# ============================================================================

monitoring = False
eve_log_path = '/var/log/suricata/eve.json'

# Whitelisted IPs (không bao giờ bị chặn)
WHITELIST_IPS = {'127.0.0.1', '192.168.1.1', '10.0.0.1'}

# Auto-unblock timeout (giây) - IP tự động được bỏ chặn sau khoảng thời gian này
AUTO_UNBLOCK_TIMEOUT = 3600  # 1 giờ

# Thread-safe stats
stats_lock = Lock()
stats = {
    'total_alerts': 0,
    'critical': 0,
    'warning': 0,
    'info': 0,
    'blocked_ips': 0,
    'ml_detections': 0,
    'suricata_detections': 0,
    'combined_detections': 0,
    'false_positive_queue': 0,
    'auto_unblocked': 0,
    'skipped_benign': 0
}

# IP blocking management
blocked_ips = {}  # {ip: {'timestamp': datetime, 'reason': str}}
blocked_ips_lock = Lock()

# Manual review queue cho các trường hợp biên
review_queue = Queue()

# Cache để lưu kết quả tạm thời
result_cache = {}
cache_lock = Lock()

# ============================================================================
# ML ENGINE SETUP
# ============================================================================

ml_available = False
ml_model = None
ml_scaler = None
ml_label_encoder = None

try:
    import joblib
    model_path = '../models'
    
    if os.path.exists(f'{model_path}/rf_model.pkl'):
        ml_model = joblib.load(f'{model_path}/rf_model.pkl')
        if hasattr(ml_model, 'verbose'):
            ml_model.verbose = 0
        ml_scaler = joblib.load(f'{model_path}/scaler.pkl')
        ml_label_encoder = joblib.load(f'{model_path}/label_encoder.pkl')
        ml_available = True
        print("[✓] ML Pipeline: Random Forest Classifier Loaded")
except Exception as e:
    print(f"[!] ML Pipeline Unavailable: {e}")

# ============================================================================
# DUAL-PIPELINE ARCHITECTURE
# ============================================================================

class SuricataPipeline:
    """
    Pipeline 1: Signature-based Detection
    Xử lý EVE JSON logs, phân tích cảnh báo từ rule matches
    """
    
    @staticmethod
    def process(event):
        """
        Phân tích event với Suricata rules
        Returns: dict hoặc None
        """
        try:
            # Lấy tất cả event types, không chỉ alert
            event_type = event.get('event_type', 'unknown')
            
            # Nếu là alert event
            if event_type == 'alert':
                alert_data = event.get('alert', {})
                signature = alert_data.get('signature', 'Unknown')
                category = alert_data.get('category', 'Uncategorized')
                
                # Severity từ Suricata rule (1=High, 2=Medium, 3=Low)
                severity_id = alert_data.get('severity', 3)
                severity_mapping = {1: 'critical', 2: 'warning', 3: 'info'}
                severity = severity_mapping.get(severity_id, 'info')
                
                # Tool detection từ signature
                tool = SuricataPipeline._detect_tool(signature)
                
                result = {
                    'source': 'Suricata',
                    'has_detection': True,
                    'timestamp': event.get('timestamp', datetime.now().isoformat()),
                    'source_ip': event.get('src_ip', 'unknown'),
                    'dest_ip': event.get('dest_ip', 'unknown'),
                    'src_port': event.get('src_port', 0),
                    'dest_port': event.get('dest_port', 0),
                    'protocol': event.get('proto', 'unknown'),
                    'signature': signature,
                    'category': category,
                    'severity': severity,
                    'severity_id': severity_id,
                    'tool_detected': tool,
                    'confidence': 1.0 if severity_id == 1 else 0.7
                }
                
                return result
            
            # Nếu là flow event (không có alert) - vẫn phân tích để ML xử lý
            else:
                result = {
                    'source': 'Suricata',
                    'has_detection': False,
                    'timestamp': event.get('timestamp', datetime.now().isoformat()),
                    'source_ip': event.get('src_ip', 'unknown'),
                    'dest_ip': event.get('dest_ip', 'unknown'),
                    'src_port': event.get('src_port', 0),
                    'dest_port': event.get('dest_port', 0),
                    'protocol': event.get('proto', 'unknown'),
                    'signature': 'No Alert',
                    'category': 'Normal Traffic',
                    'severity': 'info',
                    'severity_id': 3,
                    'tool_detected': 'N/A',
                    'confidence': 0.0
                }
                return result
            
        except Exception as e:
            print(f"[Suricata Pipeline Error] {e}")
            return None
    
    @staticmethod
    def _detect_tool(signature):
        """Xác định công cụ tấn công từ signature"""
        sig_lower = signature.lower()
        
        tools = {
            'nmap': 'Nmap',
            'hping': 'Hping3',
            'sqlmap': 'SQLMap',
            'hydra': 'Hydra',
            'loic': 'LOIC',
            'slowloris': 'Slowloris',
            'nikto': 'Nikto',
            'metasploit': 'Metasploit'
        }
        
        for keyword, tool_name in tools.items():
            if keyword in sig_lower:
                return tool_name
        
        return 'Unknown Tool'


class MachineLearningPipeline:
    """
    Pipeline 2: ML-based Detection
    Feature extraction + Random Forest classification
    """
    
    @staticmethod
    def process(event):
        """
        Phân tích event với ML model
        Returns: dict hoặc None
        """
        if not ml_available:
            return {
                'source': 'ML',
                'has_detection': False,
                'available': False,
                'prediction': 'N/A',
                'confidence': 0.0,
                'severity': 'info',
                'is_benign': True
            }
        
        try:
            # Feature extraction từ flow metadata
            features = MachineLearningPipeline._extract_features(event)
            if features is None:
                return {
                    'source': 'ML',
                    'has_detection': False,
                    'available': True,
                    'prediction': 'No Features',
                    'confidence': 0.0,
                    'severity': 'info',
                    'is_benign': True
                }
            
            # Normalization với scaler đã lưu
            features_scaled = ml_scaler.transform(features)
            
            # Random Forest prediction
            prediction = ml_model.predict(features_scaled)[0]
            probabilities = ml_model.predict_proba(features_scaled)[0]
            confidence = float(np.max(probabilities))
            
            # Decode class label
            attack_type = ml_label_encoder.inverse_transform([prediction])[0]
            
            # Map attack type sang severity
            severity = MachineLearningPipeline._map_severity(attack_type, confidence)
            
            result = {
                'source': 'ML',
                'has_detection': attack_type != 'BENIGN',
                'available': True,
                'timestamp': event.get('timestamp', datetime.now().isoformat()),
                'source_ip': event.get('src_ip', 'unknown'),
                'dest_ip': event.get('dest_ip', 'unknown'),
                'src_port': event.get('src_port', 0),
                'dest_port': event.get('dest_port', 0),
                'protocol': event.get('proto', 'unknown'),
                'prediction': attack_type,
                'confidence': confidence,
                'severity': severity,
                'is_benign': attack_type == 'BENIGN'
            }
            
            return result
            
        except Exception as e:
            print(f"[ML Pipeline Error] {e}")
            return {
                'source': 'ML',
                'has_detection': False,
                'available': True,
                'prediction': 'Error',
                'confidence': 0.0,
                'severity': 'info',
                'is_benign': True
            }
    
    @staticmethod
    def _extract_features(event):
        """
        Trích xuất 78 features theo CIC-IDS 2017 dataset
        Pad với zeros nếu thiếu features
        """
        try:
            flow = event.get('flow', {})
            
            # Basic features
            src_port = int(event.get('src_port', 0))
            dest_port = int(event.get('dest_port', 0))
            
            # Protocol mapping (TCP=6, UDP=17)
            proto_str = event.get('proto', 'TCP').upper()
            proto = 17 if proto_str == 'UDP' else 6
            
            # Flow statistics
            pkts_toserver = float(flow.get('pkts_toserver', 0))
            pkts_toclient = float(flow.get('pkts_toclient', 0))
            bytes_toserver = float(flow.get('bytes_toserver', 0))
            bytes_toclient = float(flow.get('bytes_toclient', 0))
            
            # Core feature vector
            features = [
                src_port, dest_port, proto,
                pkts_toserver, pkts_toclient,
                bytes_toserver, bytes_toclient
            ]
            
            # Pad to 78 features (CIC-IDS 2017 standard)
            while len(features) < 78:
                features.append(0.0)
            
            return np.array(features).reshape(1, -1)
            
        except (ValueError, TypeError):
            return None
    
    @staticmethod
    def _map_severity(attack_type, confidence):
        """Map attack type và confidence sang severity level"""
        if attack_type == 'BENIGN':
            return 'info'
        
        # High confidence attacks
        if confidence > 0.8:
            return 'critical'
        elif confidence > 0.6:
            return 'warning'
        else:
            return 'info'


class CorrelationModule:
    """
    Alert Correlation Logic - Tầng kiểm tra đa lớp
    Tổng hợp tín hiệu từ cả Suricata và ML pipelines
    """
    
    @staticmethod
    def correlate(suricata_result, ml_result):
        """
        Logic tương quan 4 tầng:
        1. Độ nghiêm trọng từ Signature
        2. Dự đoán ML
        3. So khớp từ khóa
        4. Tăng cường độ tin cậy ML
        """
        
        # Kiểm tra có detection không
        has_suricata_detection = suricata_result and suricata_result.get('has_detection', False)
        has_ml_detection = ml_result and ml_result.get('has_detection', False)
        
        # === BỎ QUA NẾU CẢ 2 ĐỀU LÀ INFO VÀ KHÔNG CÓ DETECTION ===
        suricata_severity = suricata_result.get('severity', 'info') if suricata_result else 'info'
        ml_severity = ml_result.get('severity', 'info') if ml_result else 'info'
        
        if (suricata_severity == 'info' and ml_severity == 'info' and 
            not has_suricata_detection and not has_ml_detection):
            # Bỏ qua traffic hoàn toàn sạch
            with stats_lock:
                stats['skipped_benign'] += 1
            return None
        
        # === TẦNG 1: Độ Nghiêm Trọng Signature ===
        base_severity = suricata_severity
        final_severity = base_severity
        
        # === TẦNG 2: Dự Đoán ML ===
        ml_upgrade = False
        attack_name = suricata_result.get('category', 'Unknown') if suricata_result else 'Unknown'
        
        if ml_result and not ml_result.get('is_benign', True):
            ml_confidence = ml_result.get('confidence', 0.0)
            
            # Nếu ML confidence > 60%, nâng cấp phán quyết
            if ml_confidence > 0.6:
                ml_upgrade = True
                attack_name = f"{ml_result['prediction']} (ML Detect)"
                
                # Merge severity (lấy cao hơn)
                severity_rank = {'info': 1, 'warning': 2, 'critical': 3}
                ml_sev_rank = severity_rank.get(ml_severity, 1)
                base_sev_rank = severity_rank.get(base_severity, 1)
                
                if ml_sev_rank > base_sev_rank:
                    final_severity = ml_severity
        
        # === TẦNG 3: So Khớp Từ Khóa ===
        if suricata_result and has_suricata_detection:
            signature_lower = suricata_result.get('signature', '').lower()
            
            # Critical keywords tự động nâng lên critical
            critical_keywords = ['ddos', 'flood', 'exploit', 'shellcode', 'trojan', 'malware']
            if any(keyword in signature_lower for keyword in critical_keywords):
                final_severity = 'critical'
            
            # Port scan tools cũng là critical
            scan_tools = ['nmap', 'masscan', 'zmap', 'port scan']
            if any(tool in signature_lower for tool in scan_tools):
                final_severity = 'critical'
        
        # === TẦNG 4: Tăng Cường Độ Tin Cậy ML ===
        if ml_result and not ml_result.get('is_benign', True):
            if ml_result.get('confidence', 0.0) > 0.8:
                final_severity = 'critical'  # Force critical nếu ML rất chắc chắn
        
        # === Tạo Alert Object Cuối Cùng ===
        alert = CorrelationModule._build_alert(
            suricata_result, 
            ml_result, 
            final_severity, 
            attack_name, 
            ml_upgrade
        )
        
        return alert
    
    @staticmethod
    def _build_alert(suricata_result, ml_result, final_severity, attack_name, ml_upgrade):
        """Tổng hợp thông tin từ tất cả nguồn"""
        
        # Base info từ Suricata hoặc ML
        base = suricata_result if suricata_result else ml_result
        
        # Suricata info
        suricata_msg = 'N/A'
        suricata_sig = 'N/A'
        suricata_sev = 'N/A'
        suricata_tool = 'N/A'
        
        if suricata_result:
            if suricata_result.get('has_detection'):
                suricata_msg = suricata_result.get('category', 'Unknown')
                suricata_sig = suricata_result.get('signature', 'Unknown')
                suricata_sev = suricata_result.get('severity', 'info')
                suricata_tool = suricata_result.get('tool_detected', 'Unknown')
            else:
                suricata_msg = 'No Alert'
                suricata_sig = 'Clean Traffic'
                suricata_sev = 'info'
                suricata_tool = 'N/A'
        
        # ML info
        ml_msg = 'N/A'
        ml_pred = 'N/A'
        ml_conf = 0.0
        ml_sev = 'N/A'
        
        if ml_result and ml_result.get('available', False):
            if ml_result.get('has_detection'):
                ml_pred = ml_result.get('prediction', 'Unknown')
                ml_conf = ml_result.get('confidence', 0.0)
                ml_sev = ml_result.get('severity', 'info')
                ml_msg = f"{ml_pred} ({ml_conf*100:.0f}%)"
            else:
                ml_pred = ml_result.get('prediction', 'BENIGN')
                ml_conf = ml_result.get('confidence', 0.0)
                ml_sev = 'info'
                ml_msg = f"{ml_pred} ({ml_conf*100:.0f}%)"
        else:
            ml_msg = 'Not Available'
        
        alert = {
            'timestamp': base.get('timestamp', datetime.now().isoformat()),
            'source_ip': base.get('source_ip', 'unknown'),
            'dest_ip': base.get('dest_ip', 'unknown'),
            'src_port': base.get('src_port', 0),
            'dest_port': base.get('dest_port', 0),
            'protocol': base.get('protocol', 'unknown'),
            
            # Suricata info
            'suricata_msg': suricata_msg,
            'signature': suricata_sig,
            'suricata_severity': suricata_sev,
            
            # ML info
            'ml_msg': ml_msg,
            'ml_prediction': ml_pred,
            'ml_confidence': ml_conf,
            'ml_severity': ml_sev,
            
            # Final decision
            'severity': final_severity,
            'attack_name': attack_name,
            'tool_detected': suricata_tool,
            'ml_upgraded': ml_upgrade,
            
            # Detection source
            'detection_source': CorrelationModule._determine_source(suricata_result, ml_result)
        }
        
        return alert
    
    @staticmethod
    def _determine_source(suricata_result, ml_result):
        """Xác định nguồn phát hiện"""
        has_suricata = suricata_result and suricata_result.get('has_detection', False)
        has_ml = ml_result and ml_result.get('has_detection', False)
        
        if has_suricata and has_ml:
            return 'BOTH'
        elif has_suricata:
            return 'SURICATA_ONLY'
        elif has_ml:
            return 'ML_ONLY'
        else:
            return 'NONE'


# ============================================================================
# AUTOMATIC RESPONSE MECHANISMS
# ============================================================================

class AutomaticResponse:
    """
    Cơ chế phản ứng tự động với biện pháp giảm thiểu false positives
    """
    
    @staticmethod
    def handle_alert(alert):
        """
        Xử lý alert và quyết định hành động
        """
        severity = alert['severity']
        source_ip = alert['source_ip']
        
        # Update stats
        with stats_lock:
            stats['total_alerts'] += 1
            stats[severity] += 1
            
            if alert['detection_source'] == 'BOTH':
                stats['combined_detections'] += 1
            elif alert['detection_source'] == 'ML_ONLY':
                stats['ml_detections'] += 1
            elif alert['detection_source'] == 'SURICATA_ONLY':
                stats['suricata_detections'] += 1
        
        # === Chỉ chặn trên critical alerts với độ tin cậy cao ===
        if severity == 'critical':
            confidence_threshold = 0.7
            
            # Kiểm tra độ tin cậy
            suricata_conf = alert.get('suricata_severity') == 'critical'
            ml_conf = alert.get('ml_confidence', 0) > confidence_threshold
            
            # Chặn nếu có độ tin cậy cao từ ít nhất 1 nguồn
            if suricata_conf or ml_conf:
                AutomaticResponse._block_ip(source_ip, alert)
            else:
                # Trường hợp biên -> Manual review queue
                AutomaticResponse._add_to_review_queue(alert)
        
        # Console output với đầy đủ thông tin
        AutomaticResponse._print_alert_detailed(alert)
        
        # Send to web clients
        socketio.emit('new_alert', alert, namespace='/')
        socketio.emit('stats_update', stats, namespace='/')
    
    @staticmethod
    def _block_ip(ip, alert):
        """
        Chặn IP với các biện pháp giảm thiểu false positives
        """
        # Whitelist check
        if ip in WHITELIST_IPS or ip == 'unknown':
            print(f"[WHITELIST] Skipped blocking {ip}")
            return
        
        # Kiểm tra đã bị chặn chưa
        with blocked_ips_lock:
            if ip in blocked_ips:
                return
        
        try:
            # Execute iptables block
            result = subprocess.run(
                ['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'],
                check=True, 
                capture_output=True, 
                timeout=3
            )
            
            # Track blocked IP
            with blocked_ips_lock:
                blocked_ips[ip] = {
                    'timestamp': datetime.now(),
                    'reason': alert['attack_name'],
                    'severity': alert['severity'],
                    'detection_source': alert['detection_source']
                }
            
            with stats_lock:
                stats['blocked_ips'] += 1
            
            print(f"[BLOCKED] {ip} | Reason: {alert['attack_name']}")
            
            # Emit block event
            socketio.emit('ip_blocked', {
                'ip': ip,
                'reason': alert['attack_name'],
                'timestamp': datetime.now().isoformat()
            }, namespace='/')
            
        except subprocess.CalledProcessError as e:
            print(f"[BLOCK FAILED] {ip}: {e}")
        except Exception as e:
            print(f"[BLOCK ERROR] {ip}: {e}")
    
    @staticmethod
    def _add_to_review_queue(alert):
        """Thêm vào hàng đợi xem xét thủ công"""
        review_queue.put(alert)
        with stats_lock:
            stats['false_positive_queue'] += 1
        
        print(f"[REVIEW QUEUE] {alert['source_ip']} | {alert['attack_name']}")
    
    @staticmethod
    def _print_alert_detailed(alert):
        """
        In alert ra console với format chi tiết
        Hiển thị đầy đủ thông tin từ Suricata, ML và kết quả cuối cùng
        """
        print("\n" + "=" * 100)
        print(f"╔══ ALERT DETECTED ══╗")
        print(f"║ Severity: [{alert['severity'].upper()}] | Source: {alert['detection_source']}")
        print(f"║ Flow: {alert['source_ip']}:{alert['src_port']} → {alert['dest_ip']}:{alert['dest_port']} ({alert['protocol']})")
        print(f"╚════════════════════╝")
        
        print(f"\n┌─── SURICATA DETECTION ───")
        print(f"│ Category    : {alert['suricata_msg']}")
        print(f"│ Signature   : {alert['signature']}")
        print(f"│ Severity    : {alert['suricata_severity']}")
        print(f"│ Tool        : {alert['tool_detected']}")
        
        print(f"\n├─── MACHINE LEARNING DETECTION ───")
        print(f"│ Prediction  : {alert['ml_prediction']}")
        print(f"│ Confidence  : {alert['ml_confidence']*100:.1f}%")
        print(f"│ Severity    : {alert['ml_severity']}")
        print(f"│ Details     : {alert['ml_msg']}")
        
        print(f"\n└─── FINAL CORRELATION RESULT ───")
        print(f"  ✓ Attack Type  : {alert['attack_name']}")
        print(f"  ✓ Final Severity: {alert['severity'].upper()}")
        print(f"  ✓ ML Upgraded  : {'Yes' if alert['ml_upgraded'] else 'No'}")
        print(f"  ✓ Detection    : {alert['detection_source']}")
        
        # Layer-by-layer decision
        print(f"\n  ┌── Correlation Layers Applied ──")
        print(f"  │ Layer 1 (Signature Severity) : {alert['suricata_severity']}")
        print(f"  │ Layer 2 (ML Prediction)      : {alert['ml_severity']} ({alert['ml_confidence']*100:.0f}%)")
        print(f"  │ Layer 3 (Keyword Match)      : {'Yes' if 'exploit' in alert['signature'].lower() or 'ddos' in alert['signature'].lower() else 'No'}")
        print(f"  │ Layer 4 (ML Confidence Boost): {'Yes' if alert['ml_confidence'] > 0.8 else 'No'}")
        print(f"  └── Final Decision: {alert['severity'].upper()}")
        
        print("=" * 100 + "\n")


def auto_unblock_monitor():
    """
    Background thread để tự động bỏ chặn IP sau timeout
    """
    while True:
        try:
            current_time = datetime.now()
            ips_to_unblock = []
            
            with blocked_ips_lock:
                for ip, info in blocked_ips.items():
                    block_duration = (current_time - info['timestamp']).total_seconds()
                    
                    if block_duration > AUTO_UNBLOCK_TIMEOUT:
                        ips_to_unblock.append(ip)
            
            # Unblock IPs
            for ip in ips_to_unblock:
                unblock_ip(ip, auto=True)
            
            time.sleep(60)  # Check mỗi phút
            
        except Exception as e:
            print(f"[Auto-Unblock Error] {e}")
            time.sleep(60)


def unblock_ip(ip, auto=False):
    """Bỏ chặn IP"""
    try:
        subprocess.run(
            ['sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
            check=True,
            capture_output=True,
            timeout=3
        )
        
        with blocked_ips_lock:
            if ip in blocked_ips:
                del blocked_ips[ip]
        
        if auto:
            with stats_lock:
                stats['auto_unblocked'] += 1
        
        print(f"[UNBLOCKED] {ip} | Auto={auto}")
        
        socketio.emit('ip_unblocked', {
            'ip': ip,
            'timestamp': datetime.now().isoformat(),
            'auto': auto
        }, namespace='/')
        
        return True
        
    except Exception as e:
        print(f"[Unblock Failed] {ip}: {e}")
        return False


# ============================================================================
# DUAL-PIPELINE PROCESSING
# ============================================================================

def process_event(line):
    """
    Xử lý event qua dual-pipeline architecture
    """
    try:
        event = json.loads(line)
        
        # Tạo flow ID để track
        flow_id = f"{event.get('flow_id', '')}_{event.get('timestamp', '')}"
        
        # Chạy 2 pipelines song song
        suricata_result = [None]
        ml_result = [None]
        
        def run_suricata():
            suricata_result[0] = SuricataPipeline.process(event)
        
        def run_ml():
            ml_result[0] = MachineLearningPipeline.process(event)
        
        # Thread 1: Suricata
        suricata_thread = Thread(target=run_suricata, daemon=True)
        suricata_thread.start()
        
        # Thread 2: ML
        ml_thread = Thread(target=run_ml, daemon=True)
        ml_thread.start()
        
        # Đợi cả 2 hoàn thành (timeout 2s)
        suricata_thread.join(timeout=2.0)
        ml_thread.join(timeout=2.0)
        
        # Correlation
        final_alert = CorrelationModule.correlate(suricata_result[0], ml_result[0])
        
        # Xử lý alert nếu có
        if final_alert:
            AutomaticResponse.handle_alert(final_alert)
        
    except json.JSONDecodeError:
        pass
    except Exception as e:
        print(f"[Pipeline Error] {e}")


# ============================================================================
# LOG MONITORING
# ============================================================================

def tail_suricata_log():
    """Monitor EVE JSON logs"""
    global monitoring
    
    print(f"[+] Monitoring: {eve_log_path}")
    
    if not os.path.exists(eve_log_path):
        print(f"[!] Log not found: {eve_log_path}")
        return
    
    try:
        with open(eve_log_path, 'r') as f:
            f.seek(0, 2)
            
            while monitoring:
                line = f.readline()
                if not line:
                    time.sleep(0.1)
                    continue
                
                process_event(line)
                
    except Exception as e:
        print(f"[!] Monitoring error: {e}")


def check_suricata_status():
    """Check Suricata process"""
    try:
        result = subprocess.run(['pgrep', '-f', 'suricata'],
                              capture_output=True, text=True, timeout=2)
        return result.returncode == 0
    except:
        return False


# ============================================================================
# FLASK ROUTES
# ============================================================================

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    with stats_lock:
        return jsonify(stats)


@app.route('/api/status')
def get_status():
    return jsonify({
        'monitoring': monitoring,
        'suricata_running': check_suricata_status(),
        'ml_available': ml_available,
        'log_path': eve_log_path
    })


@app.route('/api/blocked_ips')
def get_blocked_ips():
    """Lấy danh sách IP bị chặn"""
    with blocked_ips_lock:
        return jsonify({
            'blocked_ips': [
                {
                    'ip': ip,
                    'timestamp': info['timestamp'].isoformat(),
                    'reason': info['reason'],
                    'duration': (datetime.now() - info['timestamp']).total_seconds()
                }
                for ip, info in blocked_ips.items()
            ]
        })


@app.route('/api/unblock/<ip>', methods=['POST'])
def unblock_ip_manual(ip):
    """Bỏ chặn IP thủ công"""
    success = unblock_ip(ip, auto=False)
    return jsonify({'success': success, 'ip': ip})


@app.route('/api/review_queue')
def get_review_queue():
    """Lấy hàng đợi xem xét thủ công"""
    items = []
    temp_queue = Queue()
    
    while not review_queue.empty():
        try:
            item = review_queue.get_nowait()
            items.append(item)
            temp_queue.put(item)
        except Empty:
            break
    
    # Restore queue
    while not temp_queue.empty():
        review_queue.put(temp_queue.get())
    
    return jsonify({'queue': items, 'count': len(items)})


@app.route('/api/whitelist', methods=['GET', 'POST'])
def manage_whitelist():
    """Quản lý whitelist IPs"""
    if request.method == 'POST':
        data = request.get_json()
        ip = data.get('ip')
        if ip:
            WHITELIST_IPS.add(ip)
            return jsonify({'success': True, 'whitelist': list(WHITELIST_IPS)})
    
    return jsonify({'whitelist': list(WHITELIST_IPS)})


# ============================================================================
# SOCKETIO EVENTS
# ============================================================================

@socketio.on('connect')
def handle_connect():
    print('[+] Client connected')
    with stats_lock:
        emit('stats_update', stats)
    emit('status', {
        'monitoring': monitoring,
        'suricata_running': check_suricata_status()
    })


@socketio.on('start_monitoring')
def handle_start_monitoring():
    global monitoring
    if not monitoring:
        monitoring = True
        monitor_thread = Thread(target=tail_suricata_log, daemon=True)
        monitor_thread.start()
        emit('status', {'monitoring': True}, broadcast=True)
        print('[+] Monitoring started')


@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    global monitoring
    monitoring = False
    emit('status', {'monitoring': False}, broadcast=True)
    print('[+] Monitoring stopped')


@socketio.on('disconnect')
def handle_disconnect():
    print('[-] Client disconnected')


# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("\n" + "=" * 100)
    print("╔══════════════════════════════════════════════════════════════════════════════════════════════╗")
    print("║                    HYBRID IDS SYSTEM - Dual-Pipeline Architecture                           ║")
    print("║                    Suricata (Signature) + Random Forest (ML)                                ║")
    print("╚══════════════════════════════════════════════════════════════════════════════════════════════╝")
    print("=" * 100)
    
    print("\n┌─── PIPELINE STATUS ───")
    if check_suricata_status():
        print("│ [✓] Suricata Pipeline: RUNNING")
    else:
        print("│ [✗] Suricata Pipeline: NOT RUNNING (Start with: sudo suricata -c /etc/suricata/suricata.yaml -i eth0)")
    
    if ml_available:
        print("│ [✓] ML Pipeline: READY (Random Forest Classifier)")
    else:
        print("│ [✗] ML Pipeline: DISABLED (Models not found)")
    
    print("\n├─── CORRELATION LOGIC (4-Layer) ───")
    print("│ Layer 1: Signature Severity (Baseline from Suricata rules)")
    print("│ Layer 2: ML Prediction (Upgrade if confidence > 60%)")
    print("│ Layer 3: Keyword Matching (Critical keywords: ddos, exploit, etc.)")
    print("│ Layer 4: ML Confidence Boost (Force critical if > 80%)")
    
    print("\n├─── AUTO-RESPONSE MECHANISMS ───")
    print(f"│ ✓ Critical Alerts → Auto-block (High confidence only)")
    print(f"│ ✓ Whitelist IPs: {', '.join(WHITELIST_IPS)}")
    print(f"│ ✓ Auto-unblock Timeout: {AUTO_UNBLOCK_TIMEOUT}s ({AUTO_UNBLOCK_TIMEOUT//3600}h)")
    print(f"│ ✓ Manual Review Queue: Enabled (for edge cases)")
    print(f"│ ✓ False Positive Mitigation: Active")
    
    print("\n├─── DETECTION FILTERING ───")
    print("│ ✓ Skip Rule: Both Suricata and ML = 'info' + No detection")
    print("│ ✓ Alert on: Any warning/critical OR detection from either pipeline")
    
    print("\n├─── WEB INTERFACE ───")
    print("│ URL: http://localhost:5000")
    print("│ API Endpoints:")
    print("│   - GET  /api/stats          : System statistics")
    print("│   - GET  /api/status         : Pipeline status")
    print("│   - GET  /api/blocked_ips    : List of blocked IPs")
    print("│   - POST /api/unblock/<ip>   : Manual unblock")
    print("│   - GET  /api/review_queue   : Manual review queue")
    print("│   - GET  /api/whitelist      : Whitelist management")
    
    print("\n└─── CONSOLE OUTPUT ───")
    print("  Format: Detailed multi-line with Suricata + ML + Final Decision")
    print("  Layers: Shows all 4 correlation layers applied")
    
    print("\n" + "=" * 100)
    print("[+] Starting Hybrid IDS System...")
    print("=" * 100 + "\n")
    
    # Start auto-unblock monitor thread
    print("[+] Starting auto-unblock monitor...")
    unblock_thread = Thread(target=auto_unblock_monitor, daemon=True)
    unblock_thread.start()
    
    print("[+] All systems ready. Waiting for connections...")
    print("[+] Press Ctrl+C to stop\n")
    
    try:
        socketio.run(app, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        print("\n[!] Shutting down...")
        monitoring = False
        print("[✓] Hybrid IDS System stopped")
