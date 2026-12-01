
from scapy.all import Ether, IP, IPv6, TCP, UDP, DNS, DNSQR


def parse_packet(packet):
	packet_info = {
		"source_mac": None,
		"destination_mac": None,
		"source_ip": None,
		"destination_ip": None,
		"protocols": [],
		"source_port": None,
		"destination_port": None,
		"tcp_flags": None,
		"dns_query": None
	}

	if Ether in packet:
		if packet[Ether].src is not None:
			packet_info["source_mac"] = packet[Ether].src.lower()

		if packet[Ether].dst is not None:
			packet_info["destination_mac"] = packet[Ether].dst.lower()

		packet_info["protocols"].append("Ethernet")

	if IP in packet:
		packet_info["source_ip"] = packet[IP].src
		packet_info["destination_ip"] = packet[IP].dst
		packet_info["protocols"].append("IPv4")

	elif IPv6 in packet:
		packet_info["source_ip"] = packet[IPv6].src
		packet_info["destination_ip"] = packet[IPv6].dst
		packet_info["protocols"].append("IPv6")

	if TCP in packet:
		packet_info["source_port"] = packet[TCP].sport
		packet_info["destination_port"] = packet[TCP].dport
		packet_info["tcp_flags"] = str(packet[TCP].flags)
		packet_info["protocols"].append("TCP")

	elif UDP in packet:
		packet_info["source_port"] = packet[UDP].sport
		packet_info["destination_port"] = packet[UDP].dport
		packet_info["protocols"].append("UDP")

	if DNS in packet:
		packet_info["protocols"].append("DNS")
		if DNSQR in packet:
			query = packet[DNSQR].qname
			if isinstance(query, bytes):
				query = query.decode("utf-8", errors = "replace")
			packet_info["dns_query"] = query.rstrip(".")

	return packet_info
