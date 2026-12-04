from pathlib import Path
from src.analyzer import analyze_capture
from src.report import display_report
import json



def main():
	outfile = False
	outfile_name = ""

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

	output_type = input("Output results to a text file? (F for file, or T for terminal output): ").upper()

	if output_type != 'F' and output_type != 'T':
		print("Invalid option selected, defaulting to terminal output.")

	if (output_type == 'F'):
		while outfile == False:
			outfile_name = input("Please enter the filename or enter X to escape: ").strip().strip('"')
			if not outfile_name:
				print("Error: No output file path was provided.")
				continue
			if outfile_name.upper() == "X":
				print("Proceeding with terminal output.")
				break
			outfile = True

	try:
		print("\nReading packet capture...")
		results = analyze_capture(str(capture_path))

		if results["total_packets"] == 0:
			print("The packet capture does not contain any packets.")
			return

		if outfile:
			with open(outfile_name, "w", encoding="utf-8") as file:
				json.dump(results, file, indent=4, default=str)
			print(f"Results of packet capture have been written to {outfile_name}.txt.")
		else: 
			display_report(results)

	except Exception as error:
		print(f"\nAn error occured while analyzing the capture: {error}")


if __name__ == "__main__":
	main()