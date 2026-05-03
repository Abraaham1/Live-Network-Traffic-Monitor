from fastapi import FastAPI, Request, Query
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading
from collections import deque
from datetime import datetime
import uvicorn
import os
import json

app = FastAPI(title="Live Network Traffic Monitor")

app.mount("/static", StaticFiles(directory="static"), name="static")

packets = deque(maxlen=10000)
mflag = False
mthread = None
count = 0
total = 0

lifetime_packets = 0
lifetime_bytes = 0

service_counter = {}
protocol_counter = {}

MAP = {
    20: 'FTP-Data', 
    21: 'FTP', 22: 'SSH', 
    23: 'Telnet', 
    25: 'SMTP',
    53: 'DNS', 
    67: 'DHCP-Server', 
    68: 'DHCP-Client', 
    80: 'HTTP',
    110: 'POP3', 
    123: 'NTP', 
    137: 'NetBIOS-NS', 
    138: 'NetBIOS-DGM',
    139: 'NetBIOS-SSN', 
    143: 'IMAP', 
    161: 'SNMP', 
    162: 'SNMP-Trap',
    389: 'LDAP', 
    443: 'HTTPS', 
    445: 'SMB', 
    465: 'SMTPS',
}

def get_service(src, dst, protocol):
    if protocol == 'ICMP':
        return 'ICMP'
    try:
        src = int(src)
        dst = int(dst)
        if dst in MAP:
            return MAP[dst]
        elif src in MAP:
            return MAP[src]
        else:
            return f'Unknown-{dst}'
    except (ValueError, TypeError):
        return f'Unknown-{protocol}'

def update_counters(service, protocol):
    global service_counter, protocol_counter
    if service not in service_counter:
        service_counter[service] = 0
    service_counter[service] += 1
    
    if protocol not in protocol_counter:
        protocol_counter[protocol] = 0
    protocol_counter[protocol] += 1

def packet_callback(packet):
    global count, total, lifetime_packets, lifetime_bytes
    
    try:
        packet_info = {
            'Time': datetime.now().strftime('%H:%M:%S'),
            'Source IP': 'N/A',
            'Destination IP': 'N/A',
            'Protocol': 'UNKNOWN',
            'Source Port': 'N/A',
            'Destination Port': 'N/A',
            'Packet Size': len(packet),
            'Service': 'Unknown'
        }
        
        if IP in packet:
            packet_info['Source IP'] = packet[IP].src
            packet_info['Destination IP'] = packet[IP].dst
            
            if TCP in packet:
                packet_info['Protocol'] = 'TCP'
                packet_info['Source Port'] = packet[TCP].sport
                packet_info['Destination Port'] = packet[TCP].dport
                packet_info['Service'] = get_service(packet[TCP].sport, packet[TCP].dport, 'TCP')
            elif UDP in packet:
                packet_info['Protocol'] = 'UDP'
                packet_info['Source Port'] = packet[UDP].sport
                packet_info['Destination Port'] = packet[UDP].dport
                packet_info['Service'] = get_service(packet[UDP].sport, packet[UDP].dport, 'UDP')
            elif ICMP in packet:
                packet_info['Protocol'] = 'ICMP'
                packet_info['Source Port'] = 'N/A'
                packet_info['Destination Port'] = 'N/A'
                packet_info['Service'] = 'ICMP'
            else:
                packet_info['Protocol'] = 'OTHER'
                packet_info['Service'] = 'Unknown-Protocol'
        else:
            packet_info['Protocol'] = 'NON-IP'
            packet_info['Service'] = 'Unknown'
        
        update_counters(packet_info['Service'], packet_info['Protocol'])
        
        packets.append(packet_info)
        count += 1
        total += len(packet)
        lifetime_packets += 1
        lifetime_bytes += len(packet)
        
    except Exception as e:
        print(f"Error processing packet: {e}")

def start_sniffing(interface=None):
    global mflag
    try:
        if interface:
            sniff(prn=packet_callback, store=False, iface=interface, stop_filter=lambda x: not mflag)
        else:
            sniff(prn=packet_callback, store=False, stop_filter=lambda x: not mflag)
    except Exception as e:
        print(f"Sniffing error: {e}")
        mflag = False

@app.get("/")
async def root():
    return FileResponse("static/index.html")

@app.post("/start_monitoring")
async def start_monitoring(request: Request):
    global mflag, mthread, count, total
    global lifetime_packets, lifetime_bytes, service_counter, protocol_counter
    
    if not mflag:
        try:
            body = await request.json()
            interface = body.get('interface', None)
        except:
            interface = None
        
        mflag = True
        count = 0
        total = 0
        packets.clear()

        lifetime_packets = 0
        lifetime_bytes = 0
        service_counter = {}
        protocol_counter = {}
        
        mthread = threading.Thread(
            target=start_sniffing, args=(interface,), daemon=True
        )
        mthread.start()
        
        return JSONResponse({
            'status': 'success',
            'message': f'Live monitoring started{" on interface: " + interface if interface else ""}'
        })
    
    return JSONResponse({'status': 'warning', 'message': 'Monitoring already running'})

@app.post("/stop_monitoring")
async def stop_monitoring():
    global mflag
    if mflag:
        mflag = False
        return JSONResponse({'status': 'success', 'message': 'Monitoring stopped'})
    return JSONResponse({'status': 'warning', 'message': 'Monitoring not running'})

@app.get("/get_data")
async def get_data(
    protocol: str = Query(''),
    source_ip: str = Query(''),
    dest_ip: str = Query(''),
    limit: int = Query(500)
):
    current_data = list(packets)
    
    filtered_data = []
    for record in current_data:
        if protocol and record['Protocol'].upper() != protocol.upper():
            continue
        if source_ip and source_ip not in record['Source IP']:
            continue
        if dest_ip and dest_ip not in record['Destination IP']:
            continue
        filtered_data.append(record)
    
    return JSONResponse(filtered_data[-limit:])

@app.get("/get_statistics")
async def get_statistics():
    current_data = list(packets)
    
    top_services = sorted(service_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    top_protocols = sorted(protocol_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    
    source_ips = {}
    for record in current_data:
        source_ip = record['Source IP']
        if source_ip != 'N/A':
            source_ips[source_ip] = source_ips.get(source_ip, 0) + 1
    top_sources = sorted(source_ips.items(), key=lambda x: x[1], reverse=True)[:5]
    
    dest_ips = {}
    for record in current_data:
        dest_ip = record['Destination IP']
        if dest_ip != 'N/A':
            dest_ips[dest_ip] = dest_ips.get(dest_ip, 0) + 1
    top_destinations = sorted(dest_ips.items(), key=lambda x: x[1], reverse=True)[:5]
    
    buffer_packets = len(current_data)
    buffer_bytes = sum(int(r['Packet Size']) for r in current_data)
    avg_size = buffer_bytes / buffer_packets if buffer_packets > 0 else 0
    
    capture_duration = 0
    if len(current_data) >= 2:
        try:
            start_time = datetime.strptime(current_data[0]['Time'], '%H:%M:%S')
            end_time = datetime.strptime(current_data[-1]['Time'], '%H:%M:%S')
            capture_duration = (end_time - start_time).total_seconds()
        except:
            pass
    
    return JSONResponse({
        'total_packets': lifetime_packets,
        'buffer_packets': buffer_packets,
        'protocol_stats': dict(top_protocols),
        'avg_packet_size': round(avg_size, 2),
        'total_bytes': lifetime_bytes,
        'top_sources': [{'ip': ip, 'count': count} for ip, count in top_sources],
        'top_destinations': [{'ip': ip, 'count': count} for ip, count in top_destinations],
        'top_services': [{'service': s, 'count': c} for s, c in top_services],
        'mflag': mflag,
        'capture_duration': round(capture_duration, 2)
    })

@app.get("/get_status")
async def get_status():
    return JSONResponse({
        'mflag': mflag,
        'total_packets_captured': lifetime_packets,
        'current_buffer_size': len(packets),
        'total_bytes': lifetime_bytes,
        'buffer_max': packets.maxlen
    })

@app.get("/get_interfaces")
async def get_interfaces():
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        return JSONResponse({'interfaces': interfaces})
    except Exception as e:
        return JSONResponse({'interfaces': [], 'error': str(e)})

@app.post("/clear_buffer")
async def clear_buffer():
    global packets
    packets.clear()
    return JSONResponse({
        'status': 'success',
        'message': 'Packet buffer cleared',
        'total_packets_ever': lifetime_packets,
        'total_bytes_ever': lifetime_bytes
    })

@app.get("/get_service_stats")
async def get_service_stats():
    top_services = sorted(service_counter.items(), key=lambda x: x[1], reverse=True)
    return JSONResponse({
        'services': [{'name': s, 'count': c} for s, c in top_services],
        'protocols': [{'name': p, 'count': c} for p, c in protocol_counter.items()]
    })

if __name__ == '__main__':
    
    if os.name == 'posix' and os.geteuid() != 0:
        print("\nWARNING: Not running as root. Packet capture may fail!")
    
    uvicorn.run(app, host="0.0.0.0", port=5000, log_level="info")