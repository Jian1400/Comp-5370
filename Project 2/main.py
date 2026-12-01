from pathlib import Path
from src.analyzer import analyze_capture
from src.report import display_report



def main():
	print("=" * 50)
	print("       NETWORK PACKET ANALYZER")
	print("=" * 50)
	file_path = input("\nEnter the path to a PCAP file: ").strip().strip('"')

	if not file_path:
		print("Error: No file path was provided.")
		return

	capture_path = Path(file_path)

	if not capture_path.is_file():
		print("Error: The specified file does not exist.")
		return

	if capture_path.suffix.lower() not in [".pcap", ".pcapng"]:
		print("Error: Please provide a .pcap or.pcapng file.")
		return

	try:
		print("\nReading packet capture...")
		results = analyze_capture(str(capture_path))

		if results["total_packets"] == 0:
			print("The packet capture does not contain any packets.")
			return

		display_report(results)

	except Exception as error:
		print(f"\nAn error occured while analyzing the capture: {error}")


if __name__ == "__main__":
	main()