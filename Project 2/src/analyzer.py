from collections import Counter
from scapy.all import rdpcap, DNS, DNSQR
from src.packet_parser import parse_packet



def analyze_capture(file_path):
	packets = rdpcap(file_path)
	packet_information = []
	protocol_counts = Counter()
	dns_queries = Counter()

	for packet in packets:
		information = parse_packet(packet)
		packet_information.append(information)

		for protocol in information["protocols"]:
			protocol_counts[protocol] += 1

		if DNS in packet and packet[DNS].qr == 0 and DNSQR in packet:
			query = packet[DNSQR].qname

			if isinstance(query, bytes):
				query = query.decode("utf-8", errors = "replace")

			dns_queries[query.rstrip(".")] += 1

	results = {"total_packets": len(packets), "protocol_counts": dict(protocol_counts), "packet_information": packet_information, "dns_queries": dict(dns_queries)}

	return results