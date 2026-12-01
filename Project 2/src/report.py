def display_report(results):
	print("\n" + "=" * 50)
	print("       NETWORK PACKET ANALYZER")
	print("=" * 50)
	print(f"\nTotal Packets Analyzed: {results['total_packets']}")
	print("\nProtocol Summary")
	print("-" * 50)

	for protocol, count in results["protocol_counts"].items():
		print(f"{protocol}: {count}")

	print("\nPacket Information")
	print("-" * 50)

	for index, packet in enumerate(results["packet_information"], start = 1):
		print(f"\nPacket #{index}")
		print(f"Protocols: {', '.join(packet['protocols'])}")
		print(f"Source MAC: {packet['source_mac']}")
		print(f"Destination MAC: {packet['destination_mac']}")
		print(f"Source IP: {packet['source_ip']}")
		print(f"Destination IP: {packet['destination_ip']}")
		print(f"Source Port: {packet['source_port']}")
		print(f"Destination Port: {packet['destination_port']}")

		if packet["tcp_flags"] is not None:
			print(f"TCP Flags: {packet['tcp_flags']}")

		if packet["dns_query"] is not None:
			print(f"DNS Query: {packet['dns_query']}")

	print("\nDNS Requests")
	print("-" * 50)

	if results["dns_queries"]:
		for domain, count in results["dns_queries"].items():
			print(f"{domain}: {count}")
	else:
		print("No DNS requests found.")


	print("\n" + "=" * 50)
	print("           ANALYSIS COMPLETE")
	print("=" * 50)