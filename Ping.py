#imported required essential libraries
import os
import sys
import time
import struct
import socket
import select
import re

#constants required for ICMP messages
ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_CODE = 0

#CHECKSUM() function calculates internet checksum for ICMP packets
def checksum(data : bytes) -> int:
    """Compute Internet Checksum (RF 1071)."""
    if len(data) % 2 :
        data += b"\x00"
    s = sum(struct.unpack("!%dH"%(len(data)//2), data))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


#function to build the networking packets
#for ICMP echo request
def build_packet(ident:int,seq:int) -> bytes:
    """Create ICMP echo request packet."""
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST,ICMP_CODE,0,ident,seq)
    payload = struct.pack("!d",time.time()) + os.urandom(16) #timestamp + padding
    chksum = checksum(header + payload)
    header = struct.pack("!BBHHH",ICMP_ECHO_REQUEST,ICMP_CODE,chksum,ident,seq)
    return header + payload

#functin to extract source IP from IPv4 packet
def parse_ipv4_header(pkt:bytes):
    """Extract IPv4 header details ."""
    if len(pkt) < 20:
        return (0,None,None)
    ver_ihl = pkt[0]
    ihl = (ver_ihl & 0x0F) * 4
    ttl = pkt[8]
    src_ip = socket.inet_ntoa(pkt[12:16])
    return (ihl,ttl,src_ip)


#function for receiving single ICMP Echo Reply
def receive_one(sock:socket.socket,ident:int,seq:int,timeout:float):
    """Receive one ICMP echo reply."""
    time_limit = time.time() + timeout
    while True :
        remaining = time_limit - time.time()
        if remaining <= 0:
            return None
        r,_,_ = select.select([sock],[],[],remaining)
        if not r:
            return None

        time_received = time.time()
        packet,addr=sock.recvfrom(65535)
        ihl,ttl,src_ip = parse_ipv4_header(packet)
        if ihl == 0 or len(packet) < ihl+8 :
            continue

        icmp = packet[ihl:ihl+8]
        icmp_type,icmp_code,recv_checksum,recv_id,recv_seq = struct.unpack("!BBHHH",icmp)
        if icmp_type != ICMP_ECHO_REPLY or recv_id != ident or recv_seq != seq :
            continue

        payload = packet[ihl+8:]
        if len(payload) >= 8:
            (t_sent,) = struct.unpack("!d",payload[:8])
            rtt_ms = (time_received - t_sent) * 1000.0
        else:
            rtt_ms = None

        bytes_recv = len(packet) - ihl
        return(rtt_ms,bytes_recv,ttl,src_ip)


#do_one_ping is used to send one ICMP request and waits for reply
def do_one_ping(dest_addr:str,ident:int,seq:int,timeout:float):
    """Send one Echo Request and wait for reply."""
    with socket.socket(socket.AF_INET, socket.SOCK_RAW,socket.IPPROTO_ICMP) as sock:
        sock.settimeout(timeout)
        packet=build_packet(ident,seq)
        sock.sendto(packet,(dest_addr,1))
        result = receive_one(sock,ident,seq,timeout)
        return result

#main loop that executes repeatedly
def ping(host:str,count:int=4,timeout:float=1.0,interval: float=1.0):
    """Main ping function replicating real ping output."""
    transmitted = 0
    received = 0
    dest_ip = None
    ident = os.getpid() & 0xFFFF

    try:
        dest_ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"Error: {host} not found.Please check domain name.")
        return

    print(f"ping destination IP address in python")
    print(f"PING {host}, ({dest_ip}) : 56 data bytes")

    #loop for a given number of packets
    for seq in range(count):
        transmitted += 1
        start = time.time()
        result = do_one_ping(dest_ip,ident,seq,timeout)

        if result is None:
            print(f"Request timeout for icmp_seq{seq}")

        else:
            rtt_ms,bytes_recv,ttl,src_ip = result
            received += 1
            print(f"{bytes_recv} bytes from {src_ip} : icmp_seq = {seq} ttl = {ttl} time = {rtt_ms:.3f} ms")

        elapsed = time.time() - start
        if seq != count - 1 and elapsed < interval:
           time.sleep(interval-elapsed)

    #Display statistics
    loss = ((transmitted - received)/transmitted)*100.0
    print(f"\n-- {host} ping statistics ---")
    print(f"{transmitted} packets transmitted , {received} received , {loss:.0f}% packet loss")


#MAIN  program - Handles user input and calls ping
if __name__ == "__main__":
    print("Welcome to the Python Ping Application!\n")

    #ask the use to enter the website they want to  ping
    while True:
        user_host = input("Enter the domain you want to ping: ").strip()
        if not user_host:
            print("Enter domain cannot be empty.")
            continue

        #Run the ping for entered host
        try:
           ping(user_host,count=4,timeout=2.0)
        except KeyboardInterrupt:
           print("\nPing interrupted by user!")
           choice = input("Do you want to continue? [y/n] ").strip().lower()
           if choice not in ('y', 'yes'):
               print("\n exiting application goodbye......")
               break
           else:
               print("\n .................................\n")
               continue

        #post run choice
        choice = input("Do you want to continue? [y/n] ").strip().lower()
        if choice not in ('y', 'yes'):
            print("\n exiting application goodbye......")
            break
        else :
            print("\n .................................\n")