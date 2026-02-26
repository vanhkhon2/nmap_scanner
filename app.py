from flask import Flask, render_template, request, jsonify, Response
import subprocess, json, xml.etree.ElementTree as ET, threading, queue, shutil, re, shlex, os, sys

app = Flask(__name__)

def parse_xml(xml_text):
    result = {"hosts": [], "elapsed": "", "total_hosts": "0"}
    try:
        root = ET.fromstring(xml_text)
        fin = root.find("runstats/finished")
        if fin is not None:
            result["elapsed"] = fin.get("elapsed", "")
        he = root.find("runstats/hosts")
        if he is not None:
            result["total_hosts"] = he.get("total", "0")
        for host in root.findall("host"):
            st = host.find("status")
            status = st.get("state", "unknown") if st is not None else "unknown"
            h = {"ip":"","mac":"","vendor":"","hostnames":[],"ports":[],"os":[],"scripts":[],"status":status}
            for a in host.findall("address"):
                t = a.get("addrtype","")
                if t in ("ipv4","ipv6"): h["ip"] = a.get("addr","")
                elif t == "mac": h["mac"] = a.get("addr",""); h["vendor"] = a.get("vendor","")
            for hn in host.findall("hostnames/hostname"):
                nm = hn.get("name","")
                if nm: h["hostnames"].append(nm)
            for port in host.findall("ports/port"):
                ps = port.find("state"); svc = port.find("service")
                p = {
                    "port": port.get("portid",""), "proto": port.get("protocol",""),
                    "state": ps.get("state","") if ps is not None else "",
                    "reason": ps.get("reason","") if ps is not None else "",
                    "service": svc.get("name","") if svc is not None else "",
                    "product": svc.get("product","") if svc is not None else "",
                    "version": svc.get("version","") if svc is not None else "",
                    "extrainfo": svc.get("extrainfo","") if svc is not None else "",
                    "scripts": []
                }
                for sc in port.findall("script"):
                    p["scripts"].append({"id":sc.get("id",""),"output":sc.get("output","")})
                h["ports"].append(p)
            for om in host.findall("os/osmatch"):
                h["os"].append({"name":om.get("name",""),"accuracy":om.get("accuracy","")})
            for sc in host.findall("hostscript/script"):
                h["scripts"].append({"id":sc.get("id",""),"output":sc.get("output","")})
            result["hosts"].append(h)
    except ET.ParseError as e:
        result["parse_error"] = str(e)
    return result

def build_cmd(p):
    nmap_path = shutil.which("nmap") or "nmap"
    cmd = [nmap_path]
    target = p.get("target","").strip()
    if not target: return None, "Chưa nhập mục tiêu"

    scan_type = p.get("scan_type","common")
    type_map = {
        "common":   [],
        "fast":     ["-F"],
        "vuln":     ["-sV","--script","vuln"],
        "allports": ["-p-"],   "syn":     ["-sS"],
        "connect":  ["-sT"],   "ack":     ["-sA"],
        "window":   ["-sW"],   "fin":     ["-sF"],
        "null":     ["-sN"],   "xmas":    ["-sX"],
        "maimon":   ["-sM"],   "udp":     ["-sU"],
        "ping":     ["-sn"],
    }
    use_aggressive = scan_type == "full" or bool(p.get("aggressive"))
    if scan_type != "full":
        cmd += type_map.get(scan_type, [])

    ports = p.get("ports","").strip()
    if ports: cmd += ["-p", ports]
    elif p.get("fast_scan"): cmd += ["-F"]

    if p.get("os_detect"):       cmd += ["-O"]
    if p.get("version_detect"):  cmd += ["-sV"]
    if p.get("default_script"):  cmd += ["-sC"]
    if use_aggressive:           cmd += ["-A"]
    if p.get("udp_scan"):        cmd += ["-sU"]
    if p.get("no_ping"):         cmd += ["-Pn"]
    if p.get("traceroute"):      cmd += ["--traceroute"]
    if p.get("verbose"):         cmd += ["-v"]
    if p.get("no_dns"):          cmd += ["-n"]

    hd = p.get("host_discovery","")
    if hd == "syn_ping":   cmd += ["-PS"]
    elif hd == "ack_ping": cmd += ["-PA"]
    elif hd == "udp_ping": cmd += ["-PU"]
    elif hd == "icmp":     cmd += ["-PE"]
    elif hd == "arp":      cmd += ["-PR"]

    script = p.get("nse_script","").strip()
    if script and "--script" not in " ".join(cmd):
        cmd += ["--script", script]

    timing = p.get("timing","T3")
    cmd += [f"-{timing}"]

    custom = p.get("custom_flags","").strip()
    if custom: cmd += custom.split()

    cmd += ["-oX", "-"]
    cmd += [target]
    return cmd, None

def validate_manual_cmd(tokens):
    """
    Kiểm tra các flag trong lệnh nmap tự nhập.
    Trả về (is_valid, [danh_sach_loi]).
    """
    # Danh sách flag hợp lệ của nmap (đầy đủ)
    VALID_FLAGS = {
        # Scan types
        "-sS","-sT","-sA","-sW","-sM","-sU","-sN","-sF","-sX","-sY","-sZ",
        "-sC","-sn","-sP","-sO","-sV","-sI","-sL","-sR",
        # Host discovery
        "-Pn","-PS","-PA","-PU","-PY","-PE","-PP","-PM","-PO","-PR","-P0",
        # Ports
        "-p","-F","--top-ports","--port-ratio","--exclude-ports",
        # Timing
        "-T0","-T1","-T2","-T3","-T4","-T5",
        # Output
        "-oN","-oX","-oG","-oA","-oS","-oJ","-v","-vv","-vvv",
        "-d","-dd","-ddd","--reason","--open","--packet-trace",
        "--iflist","--log-errors","--append-output","--resume","--noninteractive",
        # Detection
        "-O","--osscan-limit","--osscan-guess","--fuzzy",
        "--version-intensity","--version-light","--version-all","--version-trace",
        # NSE
        "--script","--script-args","--script-args-file","--script-trace",
        "--script-updatedb","--script-help",
        # Firewall/IDS evasion
        "-f","--mtu","-D","-S","-e","-g","--source-port","--proxies",
        "--data","--data-string","--data-length","--ip-options","--ttl",
        "--spoof-mac","--badsum","--adler32",
        # Misc
        "-n","-R","--dns-servers","--system-dns","--traceroute",
        "-A","--reason","--open","--packet-trace","--iflist",
        "--privileged","--unprivileged","--release-memory",
        "--6","--datadir","--servicedb","--versiondb",
        "--send-eth","--send-ip","--bpf-filter",
        "--min-hostgroup","--max-hostgroup",
        "--min-parallelism","--max-parallelism",
        "--min-rtt-timeout","--max-rtt-timeout","--initial-rtt-timeout",
        "--max-retries","--host-timeout","--scan-delay","--max-scan-delay",
        "--min-rate","--max-rate",
        "--defeat-rst-ratelimit","--defeat-icmp-ratelimit",
        "--nsock-engine","--exclude","--excludefile",
        "-iL","-iR","--scanflags",
        # Timing aliases (long form)
        "--timing",
        # Help/version (allowed but won't scan)
        "-h","--help","-V","--version",
    }

    # Tập hợp các từ khóa nmap hợp lệ không bắt đầu bằng '-'
    # (giá trị đi sau các flag như --script, -p, -D, v.v.)
    FLAG_TAKES_VALUE = {
        "--script", "--script-args", "--script-args-file", "--script-help",
        "-p", "--top-ports", "--port-ratio", "--exclude-ports",
        "-D", "-S", "-e", "-g", "--source-port", "--proxies",
        "--data", "--data-string", "--data-length", "--ip-options", "--ttl",
        "--spoof-mac", "--mtu", "--dns-servers", "--datadir",
        "--servicedb", "--versiondb", "--bpf-filter", "--scanflags",
        "--min-hostgroup", "--max-hostgroup",
        "--min-parallelism", "--max-parallelism",
        "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
        "--max-retries", "--host-timeout", "--scan-delay", "--max-scan-delay",
        "--min-rate", "--max-rate", "--timing",
        "--exclude", "--excludefile", "-iL", "-iR", "--resume",
        "--oN", "--oX", "--oG", "--oA", "--oS", "-oN", "-oX", "-oG", "-oA", "-oS", "-oJ",
        "--version-intensity", "-sI",
    }

    errors = []
    i = 1  # bỏ qua 'nmap'
    prev_token = None
    while i < len(tokens):
        tok = tokens[i]

        # Nếu token trước đó là flag nhận giá trị → token này là value, bỏ qua
        if prev_token in FLAG_TAKES_VALUE:
            prev_token = tok
            i += 1
            continue

        # Bỏ qua target: token cuối không bắt đầu bằng -
        if i == len(tokens) - 1 and not tok.startswith('-'):
            i += 1
            continue

        # Token không bắt đầu bằng '-' ở giữa lệnh → KHÔNG hợp lệ
        if not tok.startswith('-'):
            errors.append(f"❌ Lệnh không hợp lệ: <code>{tok}</code> không phải là flag nmap. Hãy kiểm tra lại cú pháp lệnh.")
            prev_token = tok
            i += 1
            continue

        # Tách flag chính (ví dụ -T4 → -T, -sS → -s)
        matched = False

        # Khớp chính xác trước
        if tok in VALID_FLAGS:
            matched = True
        else:
            # Khớp prefix: -T0..-T5, -PS<port>, -PA<port>, -p<ports>...
            for vf in VALID_FLAGS:
                if tok.startswith(vf) and len(vf) >= 2:
                    matched = True
                    break

        if not matched:
            errors.append(f"❌ Flag không hợp lệ hoặc không tồn tại: <code>{tok}</code>")

        prev_token = tok
        i += 1

    return len(errors) == 0, errors


def needs_root(cmd_list):
    """Kiểm tra lệnh có cần quyền root không."""
    args = " ".join(cmd_list).lower()
    root_flags = ["-ss", "-sf", "-sn", "-sx", "-sm", "-so", "-o",
                  "--traceroute", "-pe", "-pp", "-pm", "-ps", "-pa", "-pu", "-po"]
    return any(f in args for f in root_flags)

def make_unprivileged(cmd_list):
    """Chuyển lệnh cần root sang lệnh không cần quyền, giữ nguyên kết quả tối đa."""
    result = list(cmd_list)
    args_str = " ".join(result)

    # -sS (SYN) → -sT (Connect, không cần root)
    result = ["-sT" if a == "-sS" else a for a in result]
    # -sF, -sX, -sN, -sM → -sT
    result = ["-sT" if a in ("-sF", "-sX", "-sN", "-sM") else a for a in result]
    # Bỏ -O (OS detection cần raw socket)
    result = [a for a in result if a != "-O"]
    # Bỏ --traceroute
    result = [a for a in result if a != "--traceroute"]
    # Thêm -Pn nếu chưa có (bỏ qua host discovery cần ICMP)
    if "-Pn" not in result:
        # Chèn trước -oX
        idx = result.index("-oX") if "-oX" in result else len(result) - 2
        result.insert(idx, "-Pn")

    return result

def diagnose_error(stderr_lines, returncode, cmd):
    """Phân tích lỗi nmap và trả về thông báo tiếng Việt rõ ràng."""
    stderr_text = "\n".join(stderr_lines).lower()
    errors = []

    # Kiểm tra quyền root/admin
    if any(x in stderr_text for x in ["requires root", "must be root", "you requested a scan type which requires root",
                                        "rawsock", "socket", "operation not permitted", "access is denied",
                                        "you need to be root", "winpcap", "npcap"]):
        errors.append("❌ LỖI QUYỀN: Lệnh này cần chạy với quyền Administrator (Windows) hoặc sudo (Linux/Mac)")
        errors.append("   → Windows: Mở CMD/Terminal bằng 'Run as Administrator' rồi chạy lại app.py")
        errors.append("   → Linux/Mac: Chạy: sudo python app.py")

    # Flag không hợp lệ
    if any(x in stderr_text for x in ["invalid option", "unrecognized option", "unknown option", "illegal option"]):
        errors.append("❌ LỖI FLAG: Có tham số không hợp lệ trong lệnh")
        # Tìm flag cụ thể
        for line in stderr_lines:
            if any(x in line.lower() for x in ["invalid", "unrecognized", "unknown", "illegal"]):
                errors.append(f"   → Chi tiết: {line.strip()}")

    # Target không tồn tại / không resolve được
    if any(x in stderr_text for x in ["failed to resolve", "no targets were specified",
                                        "name or service not known", "could not resolve"]):
        errors.append("❌ LỖI TARGET: Không thể kết nối hoặc phân giải tên miền mục tiêu")
        errors.append("   → Kiểm tra lại địa chỉ IP / hostname")
        errors.append("   → Kiểm tra kết nối mạng")

    # Nmap không tìm thấy
    if returncode == -2 or "not found" in stderr_text or returncode == 127:
        errors.append("❌ LỖI: Không tìm thấy nmap. Hãy cài đặt nmap hoặc kiểm tra PATH")

    # Script không tồn tại
    if any(x in stderr_text for x in ["no such file", "can't open", "script not found"]):
        errors.append("❌ LỖI SCRIPT: Script NSE không tìm thấy")
        for line in stderr_lines:
            if any(x in line.lower() for x in ["no such", "can't open", "script not found"]):
                errors.append(f"   → {line.strip()}")

    # Port scan cần quyền
    if "-ss" in " ".join(cmd).lower() or "-so" in " ".join(cmd).lower():
        if returncode != 0 and not errors:
            errors.append("❌ SYN/OS scan cần quyền Administrator/root")

    return errors

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/preview", methods=["POST"])
def preview():
    cmd, err = build_cmd(request.json or {})
    if err: return jsonify({"error": err})
    # Bỏ -oX - khỏi display để người dùng không thấy flag nội bộ
    display = ["nmap"] + [a for a in cmd[1:] if a not in ("-oX", "-")]
    return jsonify({"command": " ".join(display)})

@app.route("/debug")
def debug():
    nmap_path = shutil.which("nmap")
    info = {"nmap_path": nmap_path or "NOT FOUND"}
    if nmap_path:
        try:
            r = subprocess.run([nmap_path, "--version"], capture_output=True, text=True, timeout=5)
            info["version"] = r.stdout.strip().split("\n")[0]
        except Exception as e:
            info["version_error"] = str(e)
        try:
            r = subprocess.run([nmap_path, "-sn", "-oX", "-", "scanme.org"],
                               capture_output=True, text=True, timeout=30)
            info["test_returncode"] = r.returncode
            info["test_stderr"] = r.stderr[:300]
            info["test_xml_bytes"] = len(r.stdout)
            info["test_xml_preview"] = r.stdout[:400]
        except Exception as e:
            info["test_error"] = str(e)
    return jsonify(info)

@app.route("/validate-cmd", methods=["POST"])
def validate_cmd_route():
    """Validate lệnh nmap tự nhập theo thời gian thực."""
    data = request.json or {}
    raw = data.get("cmd", "").strip()
    if not raw:
        return jsonify({"valid": True, "errors": []})
    clean = re.sub(r'^.*?nmap(?:\.exe)?', 'nmap', raw, count=1, flags=re.IGNORECASE)
    try:
        tokens = shlex.split(clean, posix=(os.name != 'nt'))
    except Exception:
        tokens = clean.split()
    if len(tokens) < 2:
        return jsonify({"valid": True, "errors": []})
    valid, errors = validate_manual_cmd(tokens)
    return jsonify({"valid": valid, "errors": errors})


@app.route("/scan", methods=["POST"])
def scan():
    data = request.json or {}

    manual_cmd = data.get("manual_cmd", "").strip()
    if manual_cmd:
        nmap_path = shutil.which("nmap") or "nmap"
        # Bỏ đường dẫn đầy đủ trước nmap
        clean = re.sub(r'^.*?nmap(?:\.exe)?', 'nmap', manual_cmd, count=1, flags=re.IGNORECASE)
        try:
            tokens = shlex.split(clean, posix=(os.name != 'nt'))
        except Exception:
            tokens = clean.split()
        if not tokens:
            return jsonify({"error": "Lệnh trống"}), 400

        # ── VALIDATE FLAG TRƯỚC KHI CHẠY ──────────────────────────────────
        valid, flag_errors = validate_manual_cmd(tokens)
        if not valid:
            return jsonify({
                "error": "Lệnh chứa flag không hợp lệ",
                "details": flag_errors
            }), 400

        tokens[0] = nmap_path
        # Thêm -oX - nếu chưa có (chèn trước target cuối cùng)
        if "-oX" not in tokens:
            tokens = tokens[:-1] + ["-oX", "-", tokens[-1]]
        else:
            # Đã có -oX, đảm bảo sau nó là - (stdout)
            ix = tokens.index("-oX")
            if ix + 1 < len(tokens) and tokens[ix+1] != "-":
                tokens.insert(ix + 1, "-")
        cmd = tokens
        # Display không hiện -oX -
        display_manual = "nmap " + " ".join(
            t for t in tokens[1:] if t not in ("-oX", "-") or False
        )
        # Loại -oX và giá trị ngay sau nó khỏi display
        disp_tokens = tokens[1:]
        disp_clean = []
        skip_next = False
        for t in disp_tokens:
            if skip_next:
                skip_next = False
                continue
            if t == "-oX":
                skip_next = True
                continue
            disp_clean.append(t)
        display_manual = "nmap " + " ".join(disp_clean)
    else:
        cmd, err = build_cmd(data)
        if err: return jsonify({"error": err}), 400

    def stream():
        current_cmd = list(cmd)

        # ── Helper: ẩn -oX - khỏi display ───────────────────────────────
        def make_display(c):
            is_sudo = len(c) > 1 and "sudo" in str(c[0])
            start   = 2 if is_sudo else 1   # bỏ [sudo] nmap
            prefix  = "sudo nmap " if is_sudo else "nmap "
            clean = []
            skip = False
            for t in c[start:]:
                if skip: skip = False; continue
                if t == "-oX": skip = True; continue
                clean.append(t)
            return prefix + " ".join(clean)

        # ── Helper: chạy lệnh, trả về (log_lines, xml, rc, sse_events) ──
        def run_proc(run_list):
            """Chạy lệnh nmap, trả về (log_lines, xml_data, returncode, events[])"""
            p = subprocess.Popen(
                run_list,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace'
            )
            lines  = []
            events = []
            q_loc  = queue.Queue()
            xml_buf = []

            def _err():
                for ln in p.stderr: q_loc.put(ln.rstrip())
                q_loc.put(None)
            def _out():
                xml_buf.append(p.stdout.read())

            threading.Thread(target=_err, daemon=True).start()
            threading.Thread(target=_out, daemon=True).start()

            while True:
                item = q_loc.get()
                if item is None: break
                lines.append(item)
                ltype = 'log_warn' if any(x in item.lower() for x in [
                    'error','failed','denied','invalid','permission','warning']) else 'log'
                events.append(f"data:{json.dumps({'type':ltype,'line':item})}\n\n")

            p.wait()
            return lines, (xml_buf[0] if xml_buf else ""), p.returncode, events

        PERM_KW = [
            "requires root", "must be root", "rawsock",
            "operation not permitted", "access is denied",
            "you need to be root", "winpcap", "npcap",
            "you requested a scan type which requires root",
            "socket", "requires npcap", "missing npcap"
        ]

        # Npcap keywords riêng (Windows)
        NPCAP_KW = [
            "npcap", "winpcap", "requires npcap",
            "you requested a scan type which requires npcap",
            "could not import all necessary npcap",
            "npcap driver"
        ]

        def make_connect_fallback(orig_cmd):
            """
            Chuyển lệnh cần Npcap/raw socket → lệnh chạy được không cần Npcap.
            Loại bỏ TẤT CẢ flag cần raw socket hoặc Npcap driver.
            """
            result = list(orig_cmd)

            # Thay thế các scan type cần raw socket → Connect scan
            RAW_SCAN = {"-sS", "-sF", "-sN", "-sX", "-sM", "-sA", "-sW", "-sY", "-sZ"}
            result = ["-sT" if t in RAW_SCAN else t for t in result]

            # Loại bỏ hoàn toàn các flag cần Npcap/raw socket
            REMOVE_FLAGS = {
                "-sU",           # UDP scan cần Npcap
                "-O",            # OS detect cần raw socket
                "--traceroute",  # cần raw socket
                "-sO",           # IP protocol scan
                "--osscan-guess","--osscan-limit",  # liên quan OS detect
            }
            result = [t for t in result if t not in REMOVE_FLAGS]

            # Nếu có -A (aggressive = -O -sV -sC --traceroute), giữ lại nhưng bỏ -O effect
            # -A vẫn chạy được một phần (-sV -sC), chỉ fail phần -O
            # Không bỏ -A vì -sV và -sC vẫn hoạt động

            # Thêm -Pn để tránh ICMP ping (cần raw socket)
            if "-Pn" not in result:
                idx = result.index("-oX") if "-oX" in result else len(result) - 1
                result.insert(idx, "-Pn")

            return result

        display_cmd = make_display(current_cmd)

        try:
            yield f"data:{json.dumps({'type':'log','line':'▶ Lệnh: ' + display_cmd})}\n\n"
            yield f"data:{json.dumps({'type':'log','line':'─'*50})}\n\n"

            # ── LẦN CHẠY 1 ───────────────────────────────────────────────
            log_lines, xml_data, rc, events = run_proc(current_cmd)
            for ev in events: yield ev
            yield f"data:{json.dumps({'type':'log','line':f'Exit code: {rc} | XML: {len(xml_data)} bytes'})}\n\n"

            # ── KIỂM TRA LỖI QUYỀN / NPCAP ──────────────────────────────
            full_log = "\n".join(log_lines).lower()
            is_npcap = any(k in full_log for k in NPCAP_KW)
            is_perm  = (rc != 0 or not xml_data.strip()) and any(k in full_log for k in PERM_KW)

            if is_perm:
                if is_npcap and os.name == 'nt':
                    # ── Windows + Npcap thiếu → fallback Connect scan ────
                    fallback_cmd = make_connect_fallback(current_cmd)
                    display_cmd  = make_display(fallback_cmd)
                    yield f"data:{json.dumps({'type':'log_warn','line':'⚠️ Npcap chưa cài/chưa bật — tự động chuyển sang Connect scan (-sT)...'})}\n\n"
                    yield f"data:{json.dumps({'type':'log_warn','line':'   💡 Cài Npcap từ https://npcap.com + chạy CMD as Administrator để dùng đầy đủ tính năng'})}\n\n"
                    yield f"data:{json.dumps({'type':'log','line':'▶ Fallback: ' + display_cmd})}\n\n"

                    log_lines, xml_data, rc, events = run_proc(fallback_cmd)
                    for ev in events: yield ev
                    yield f"data:{json.dumps({'type':'log','line':f'Fallback exit: {rc} | XML: {len(xml_data)} bytes'})}\n\n"

                    # Nếu fallback vẫn có lỗi Npcap (ví dụ còn -A), thử lần nữa chỉ giữ -sT -sV -Pn
                    if not xml_data.strip() and any(k in "\n".join(log_lines).lower() for k in NPCAP_KW):
                        minimal_nmap = shutil.which("nmap") or "nmap"
                        target = fallback_cmd[-1]  # target luôn ở cuối
                        # Giữ lại: -sT, -sV, -sC, ports, timing, -Pn
                        minimal_cmd = [minimal_nmap, "-sT", "-sV", "-Pn"]
                        # Thêm -p nếu có
                        for i, t in enumerate(fallback_cmd):
                            if t == "-p" and i+1 < len(fallback_cmd):
                                minimal_cmd += ["-p", fallback_cmd[i+1]]
                        # Thêm timing
                        for t in fallback_cmd:
                            if re.match(r'^-T[0-5]$', t):
                                minimal_cmd.append(t)
                        minimal_cmd += ["-oX", "-", target]
                        display_cmd = make_display(minimal_cmd)
                        yield f"data:{json.dumps({'type':'log_warn','line':'⚠️ Tiếp tục fallback — chỉ giữ -sT -sV -Pn...'})}\n\n"
                        yield f"data:{json.dumps({'type':'log','line':'▶ Minimal: ' + display_cmd})}\n\n"
                        log_lines, xml_data, rc, events = run_proc(minimal_cmd)
                        for ev in events: yield ev
                        yield f"data:{json.dumps({'type':'log','line':f'Minimal exit: {rc} | XML: {len(xml_data)} bytes'})}\n\n"

                elif not is_npcap and os.name == 'nt':
                    yield f"data:{json.dumps({'type':'log_error','line':'❌ LỖI QUYỀN (Windows): Mở CMD bằng Run as Administrator rồi chạy lại app.py'})}\n\n"

                elif os.name != 'nt':
                    sudo_path = shutil.which("sudo")
                    if sudo_path:
                        sudo_cmd    = [sudo_path] + current_cmd
                        display_cmd = make_display(sudo_cmd)
                        yield f"data:{json.dumps({'type':'log_warn','line':'⚠️ Cần quyền root — tự động thử lại với sudo...'})}\n\n"
                        yield f"data:{json.dumps({'type':'log','line':'▶ Retry: ' + display_cmd})}\n\n"
                        log_lines, xml_data, rc, events = run_proc(sudo_cmd)
                        for ev in events: yield ev
                        yield f"data:{json.dumps({'type':'log','line':f'Sudo exit: {rc} | XML: {len(xml_data)} bytes'})}\n\n"
                        if (rc != 0 or not xml_data.strip()) and any(k in "\n".join(log_lines).lower() for k in PERM_KW):
                            yield f"data:{json.dumps({'type':'log_error','line':'❌ sudo cũng thất bại — hãy chạy: sudo python app.py'})}\n\n"
                    else:
                        yield f"data:{json.dumps({'type':'log_error','line':'❌ LỖI QUYỀN: Chạy sudo python app.py để dùng các lệnh cần quyền root'})}\n\n"

            # ── CHẨN ĐOÁN LỖI KHÁC ───────────────────────────────────────
            if rc != 0 or not xml_data.strip():
                diag = diagnose_error(log_lines, rc, current_cmd)
                diag = [d for d in diag if not any(k in d for k in [
                    "LỖI QUYỀN", "Administrator", "sudo python", "Run as"])]
                if diag:
                    yield f"data:{json.dumps({'type':'log','line':'─'*50})}\n\n"
                    yield f"data:{json.dumps({'type':'log','line':'🔍 CHẨN ĐOÁN:'})}\n\n"
                    for msg in diag:
                        yield f"data:{json.dumps({'type':'log_error','line':msg})}\n\n"
                    yield f"data:{json.dumps({'type':'log','line':'─'*50})}\n\n"
                elif not xml_data.strip():
                    yield f"data:{json.dumps({'type':'log_error','line':'❌ nmap không trả về kết quả XML'})}\n\n"
                    for line in log_lines[:10]:
                        yield f"data:{json.dumps({'type':'log_warn','line':'  ' + line})}\n\n"

                yield f"data:{json.dumps({'type':'result','data':{'hosts':[],'elapsed':'','total_hosts':'0'},'raw':chr(10).join(log_lines),'xml':'','cmd':display_cmd,'code':rc})}\n\n"
                yield f"data:{json.dumps({'type':'done'})}\n\n"
                return

            parsed = parse_xml(xml_data)
            if parsed.get("parse_error"):
                yield f"data:{json.dumps({'type':'log_error','line':'❌ Lỗi parse XML: ' + parsed['parse_error']})}\n\n"

            yield f"data:{json.dumps({'type':'result','data':parsed,'raw':chr(10).join(log_lines),'xml':xml_data,'cmd':display_cmd,'code':rc})}\n\n"
            yield f"data:{json.dumps({'type':'done'})}\n\n"

        except FileNotFoundError:
            yield f"data:{json.dumps({'type':'log_error','line':'❌ Không tìm thấy nmap! Hãy cài đặt nmap và thêm vào PATH'})}\n\n"
            yield f"data:{json.dumps({'type':'done'})}\n\n"
        except Exception as ex:
            yield f"data:{json.dumps({'type':'log_error','line':'❌ Lỗi hệ thống: ' + str(ex)})}\n\n"
            yield f"data:{json.dumps({'type':'done'})}\n\n"

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000, threaded=True)
