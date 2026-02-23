from scapy.all import sniff, IP, TCP, ICMP
from logger import log_alert
from rules import detect_port_scan, detect_icmp_flood, detect_syn_flood

def handle_packet(pkt):
    if IP not in pkt:
        return

    src = pkt[IP].src

    if TCP in pkt:
        dport = pkt[TCP].dport
        flags = pkt[TCP].flags

        hit, msg = detect_port_scan(src, dport)
        if hit:
            log_alert(msg)

        if flags == "S":
            hit, msg = detect_syn_flood(src)
            if hit:
                log_alert(msg)

    if ICMP in pkt:
        hit, msg = detect_icmp_flood(src)
        if hit:
            log_alert(msg)

def main():
    print("Mini IDS started...")
    print("Run PowerShell as Admin. Press CTRL+C to stop.")
    sniff(prn=handle_packet, store=False)

if __name__ == "__main__":
    main()