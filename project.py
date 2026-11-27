# Fields: 
        # Source IP:	int64, converted from octets to 32-bit integer
        # Source Port:	int64
        # Destination IP:	int64, converted from octets to 32-bit integer
        # Destination Port:	int64
        # Protocol:	int64, IANA protocole code
        # Timestamp:	datetime64[us], i think numpy converts this to unix epoch
        # Flow Duration:	int64
        # Total Fwd Packets:	int64
        # Total Backward Packets:	int64
        # Total Length of Fwd Packets:	int64
        # Total Length of Bwd Packets:	int64
        # Fwd Packet Length Max:	int64
        # Fwd Packet Length Min:	int64
        # Fwd Packet Length Mean:	float64
        # Fwd Packet Length Std:	float64
        # Bwd Packet Length Max:	int64
        # Bwd Packet Length Min:	int64
        # Bwd Packet Length Mean:	float64
        # Bwd Packet Length Std:	float64
        # Flow Bytes/s:	float64
        # Flow Packets/s:	float64
        # Flow IAT Mean:	float64
        # Flow IAT Std:	float64
        # Flow IAT Max:	int64
        # Flow IAT Min:	int64
        # Fwd IAT Total:	int64
        # Fwd IAT Mean:	float64
        # Fwd IAT Std:	float64
        # Fwd IAT Max:	int64
        # Fwd IAT Min:	int64
        # Bwd IAT Total:	int64
        # Bwd IAT Mean:	float64
        # Bwd IAT Std:	float64
        # Bwd IAT Max:	int64
        # Bwd IAT Min:	int64
        # Fwd PSH Flags:	int64
        # Bwd PSH Flags:	int64
        # Fwd URG Flags:	int64
        # Bwd URG Flags:	int64
        # Fwd Header Length:	int64
        # Bwd Header Length:	int64
        # Fwd Packets/s:	float64
        # Bwd Packets/s:	float64
        # Min Packet Length:	int64
        # Max Packet Length:	int64
        # Packet Length Mean:	float64
        # Packet Length Std:	float64
        # Packet Length Variance:	float64
        # FIN Flag Count:	int64
        # SYN Flag Count:	int64
        # RST Flag Count:	int64
        # PSH Flag Count:	int64
        # ACK Flag Count:	int64
        # URG Flag Count:	int64
        # CWE Flag Count:	int64
        # ECE Flag Count:	int64
        # Down/Up Ratio:	int64
        # Average Packet Size:	float64
        # Avg Fwd Segment Size:	float64
        # Avg Bwd Segment Size:	float64
        # Fwd Header Length.1:	int64
        # Fwd Avg Bytes/Bulk:	int64
        # Fwd Avg Packets/Bulk:	int64
        # Fwd Avg Bulk Rate:	int64
        # Bwd Avg Bytes/Bulk:	int64
        # Bwd Avg Packets/Bulk:	int64
        # Bwd Avg Bulk Rate:	int64
        # Subflow Fwd Packets:	int64
        # Subflow Fwd Bytes:	int64
        # Subflow Bwd Packets:	int64
        # Subflow Bwd Bytes:	int64
        # Init_Win_bytes_forward:	int64
        # Init_Win_bytes_backward:	int64
        # act_data_pkt_fwd:	int64
        # min_seg_size_forward:	int64
        # Active Mean:	float64
        # Active Std:	float64
        # Active Max:	int64
        # Active Min:	int64
        # Idle Mean:	float64
        # Idle Std:	float64
        # Idle Max:	int64
        # Idle Min:	int64
        # Label:	int64, -1 if BENIGN, +1 if other (attack)

import numpy as np
import pandas as pd

import re
import ipaddress

cicids2017_fpath = '../MachineLearningCSV/MachineLearningCVE/'
cicids2017_fname_l = ['Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv', 
                'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv', 
                'Friday-WorkingHours-Morning.pcap_ISCX.csv', 
                'Monday-WorkingHours.pcap_ISCX.csv', 
                'Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv', 
                'Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv', 
                'Tuesday-WorkingHours.pcap_ISCX.csv',
                'Wednesday-workingHours.pcap_ISCX.csv',
          ]

label_indices = {
    "Source IP": 0,
    "Source Port": 1,
    "Destination IP": 2,
    "Destination Port": 3,
    "Protocol": 4,
    "Timestamp": 5,
    "Flow Duration": 6,
    "Total Fwd Packets": 7,
    "Total Backward Packets": 8,
    "Total Length of Fwd Packets": 9,
    "Total Length of Bwd Packets": 10,
    "Fwd Packet Length Max": 11,
    "Fwd Packet Length Min": 12,
    "Fwd Packet Length Mean": 13,
    "Fwd Packet Length Std": 14,
    "Bwd Packet Length Max": 15,
    "Bwd Packet Length Min": 16,
    "Bwd Packet Length Mean": 17,
    "Bwd Packet Length Std": 18,
    "Flow Bytes/s": 19,
    "Flow Packets/s": 20,
    "Flow IAT Mean": 21,
    "Flow IAT Std": 22,
    "Flow IAT Max": 23,
    "Flow IAT Min": 24,
    "Fwd IAT Total": 25,
    "Fwd IAT Mean": 26,
    "Fwd IAT Std": 27,
    "Fwd IAT Max": 28,
    "Fwd IAT Min": 29,
    "Bwd IAT Total": 30,
    "Bwd IAT Mean": 31,
    "Bwd IAT Std": 32,
    "Bwd IAT Max": 33,
    "Bwd IAT Min": 34,
    "Fwd PSH Flags": 35,
    "Bwd PSH Flags": 36,
    "Fwd URG Flags": 37,
    "Bwd URG Flags": 38,
    "Fwd Header Length": 39,
    "Bwd Header Length": 40,
    "Fwd Packets/s": 41,
    "Bwd Packets/s": 42,
    "Min Packet Length": 43,
    "Max Packet Length": 44,
    "Packet Length Mean": 45,
    "Packet Length Std": 46,
    "Packet Length Variance": 47,
    "FIN Flag Count": 48,
    "SYN Flag Count": 49,
    "RST Flag Count": 50,
    "PSH Flag Count": 51,
    "ACK Flag Count": 52,
    "URG Flag Count": 53,
    "CWE Flag Count": 54,
    "ECE Flag Count": 55,
    "Down/Up Ratio": 56,
    "Average Packet Size": 57,
    "Avg Fwd Segment Size": 58,
    "Avg Bwd Segment Size": 59,
    "Fwd Header Length.1": 60,
    "Fwd Avg Bytes/Bulk": 61,
    "Fwd Avg Packets/Bulk": 62,
    "Fwd Avg Bulk Rate": 63,
    "Bwd Avg Bytes/Bulk": 64,
    "Bwd Avg Packets/Bulk": 65,
    "Bwd Avg Bulk Rate": 66,
    "Subflow Fwd Packets": 67,
    "Subflow Fwd Bytes": 68,
    "Subflow Bwd Packets": 69,
    "Subflow Bwd Bytes": 70,
    "Init_Win_bytes_forward": 71,
    "Init_Win_bytes_backward": 72,
    "act_data_pkt_fwd": 73,
    "min_seg_size_forward": 74,
    "Active Mean": 75,
    "Active Std": 76,
    "Active Max": 77,
    "Active Min": 78,
    "Idle Mean": 79,
    "Idle Std": 80,
    "Idle Max": 81,
    "Idle Min": 82,
    "Label": 83,
}


def convert_ip_octet(ip_str): 
    return int(ipaddress.ip_address(ip_str))

def convert_label(label_str): 
    label_re = re.compile(r'BENIGN')
    if(re.match(label_re, label_str) is None): 
        return -1
    return +1



input_converters = {"Source IP": convert_ip_octet, \
                    "Destination IP": convert_ip_octet, \
                    "Label": convert_label}

# import and return as numpy array
def import_cicids2017(fname_idx_l = None):
    data1 = import_cicids2017_df(fname_idx_l)
    # convert to numpy, minus id field
    data2 = data1.iloc[:, 1:].to_numpy()
    return data2

# import and return as dataframe
def import_cicids2017_df(fname_idx_l = None):
    data1 = None
    if(fname_idx_l is None): 
        fname_l = cicids2017_fname_l
    else: 
        fname_l = [cicids2017_fname_l[i] for i in fname_idx_l]
    for f in fname_l:
        print(f'Reading file {f}')
        data_new = pd.read_csv(cicids2017_fpath + f, \
                            engine = 'python', \
                            sep = r',\s*', parse_dates = ["Timestamp"], \
                            converters = input_converters, \
                              encoding_errors = 'replace')
        if(data1 is None): 
            data1 = data_new
        else: 
            pd.concat([data1, data_new])
    print("Read all files.")
    return data1

data = import_cicids2017()

print("done")