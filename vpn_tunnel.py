#!/usr/bin/env python3
"""
Secure VPN-like Tunnel Implementation
A Python-based VPN prototype with encryption and performance analysis
"""

import socket
import ssl
import threading
import time
import struct
import hashlib
import hmac
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import logging
import argparse
import json

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class VPNStats:
    """Performance and connection statistics"""
    def __init__(self):
        self.bytes_sent = 0
        self.bytes_received = 0
        self.packets_sent = 0
        self.packets_received = 0
        self.start_time = time.time()
        self.encryption_time = 0
        self.decryption_time = 0
    
    def add_sent(self, bytes_count):
        self.bytes_sent += bytes_count
        self.packets_sent += 1
    
    def add_received(self, bytes_count):
        self.bytes_received += bytes_count
        self.packets_received += 1
    
    def get_stats(self):
        elapsed = time.time() - self.start_time
        return {
            'elapsed_time': elapsed,
            'bytes_sent': self.bytes_sent,
            'bytes_received': self.bytes_received,
            'packets_sent': self.packets_sent,
            'packets_received': self.packets_received,
            'throughput_sent': self.bytes_sent / elapsed if elapsed > 0 else 0,
            'throughput_received': self.bytes_received / elapsed if elapsed > 0 else 0,
            'avg_encryption_time': self.encryption_time / max(1, self.packets_sent),
            'avg_decryption_time': self.decryption_time / max(1, self.packets_received)
        }

class CryptoEngine:
    """Handles encryption and decryption operations"""
    
    def __init__(self, key=None):
        if key is None:
            self.key = os.urandom(32)  # 256-bit AES key
        else:
            self.key = self._derive_key(key)
    
    def _derive_key(self, password):
        """Derive encryption key from password using PBKDF2"""
        salt = b'vpn_tunnel_salt'  # In production, use random salt
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return kdf.derive(password.encode())
    
    def encrypt(self, data):
        """Encrypt data using AES-GCM"""
        iv = os.urandom(12)  # 96-bit IV for GCM
        cipher = Cipher(algorithms.AES(self.key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        return iv + encryptor.tag + ciphertext
    
    def decrypt(self, encrypted_data):
        """Decrypt data using AES-GCM"""
        iv = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]
        
        cipher = Cipher(algorithms.AES(self.key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

class VPNPacket:
    """VPN packet structure with headers"""
    
    HEADER_FORMAT = '!HHI'  # version, flags, sequence
    HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
    
    def __init__(self, data, sequence=0, flags=0):
        self.version = 1
        self.flags = flags
        self.sequence = sequence
        self.data = data
    
    def pack(self):
        """Pack packet into bytes"""
        header = struct.pack(self.HEADER_FORMAT, self.version, self.flags, self.sequence)
        return header + self.data
    
    @classmethod
    def unpack(cls, packet_bytes):
        """Unpack packet from bytes"""
        if len(packet_bytes) < cls.HEADER_SIZE:
            raise ValueError("Packet too small")
        
        header = packet_bytes[:cls.HEADER_SIZE]
        data = packet_bytes[cls.HEADER_SIZE:]
        
        version, flags, sequence = struct.unpack(cls.HEADER_FORMAT, header)
        
        packet = cls(data, sequence, flags)
        packet.version = version
        return packet

class VPNTunnel:
    """Main VPN tunnel implementation"""
    
    def __init__(self, is_server=False, host='localhost', port=8080, password='defaultpass', use_tls=True):
        self.is_server = is_server
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.crypto = CryptoEngine(password)
        self.stats = VPNStats()
        self.running = False
        self.connections = {}
        self.sequence_counter = 0
        
        # TLS context setup
        if use_tls:
            self.ssl_context = ssl.create_default_context()
            if is_server:
                self.ssl_context.check_hostname = False
                self.ssl_context.verify_mode = ssl.CERT_NONE
    
    def _log_packet(self, direction, packet, encrypted_size=None):
        """Log packet information for debugging"""
        size = encrypted_size if encrypted_size else len(packet.data)
        logger.info(f"{direction} - Seq: {packet.sequence}, Size: {size}, Flags: {packet.flags}")
    
    def _handle_client_connection(self, client_socket, addr):
        """Handle individual client connection (server mode)"""
        logger.info(f"New connection from {addr}")
        
        try:
            while self.running:
                # Receive encrypted packet
                size_data = client_socket.recv(4)
                if not size_data:
                    break
                
                packet_size = struct.unpack('!I', size_data)[0]
                encrypted_data = b''
                
                while len(encrypted_data) < packet_size:
                    chunk = client_socket.recv(packet_size - len(encrypted_data))
                    if not chunk:
                        break
                    encrypted_data += chunk
                
                if len(encrypted_data) != packet_size:
                    break
                
                # Decrypt and unpack
                start_time = time.time()
                decrypted_data = self.crypto.decrypt(encrypted_data)
                self.stats.decryption_time += time.time() - start_time
                
                packet = VPNPacket.unpack(decrypted_data)
                self._log_packet("RECV", packet, len(encrypted_data))
                
                self.stats.add_received(len(encrypted_data))
                
                # Echo back (for testing)
                response_packet = VPNPacket(f"Echo: {packet.data.decode()}".encode(), 
                                          self.sequence_counter)
                self.sequence_counter += 1
                
                self._send_packet(client_socket, response_packet)
                
        except Exception as e:
            logger.error(f"Connection error with {addr}: {e}")
        finally:
            client_socket.close()
            logger.info(f"Connection closed with {addr}")
    
    def _send_packet(self, socket_conn, packet):
        """Send encrypted packet"""
        try:
            # Pack and encrypt
            packet_data = packet.pack()
            
            start_time = time.time()
            encrypted_data = self.crypto.encrypt(packet_data)
            self.stats.encryption_time += time.time() - start_time
            
            # Send size first, then data
            size_header = struct.pack('!I', len(encrypted_data))
            socket_conn.send(size_header + encrypted_data)
            
            self._log_packet("SENT", packet, len(encrypted_data))
            self.stats.add_sent(len(encrypted_data))
            
        except Exception as e:
            logger.error(f"Send error: {e}")
    
    def start_server(self):
        """Start VPN server"""
        logger.info(f"Starting VPN server on {self.host}:{self.port}")
        
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        
        self.running = True
        
        try:
            while self.running:
                client_socket, addr = server_socket.accept()
                
                # Wrap with TLS if enabled
                if self.use_tls:
                    # For demo purposes, using self-signed cert
                    # In production, use proper certificates
                    pass
                
                # Handle client in separate thread
                client_thread = threading.Thread(
                    target=self._handle_client_connection,
                    args=(client_socket, addr)
                )
                client_thread.daemon = True
                client_thread.start()
                
        except KeyboardInterrupt:
            logger.info("Server shutdown requested")
        finally:
            self.running = False
            server_socket.close()
    
    def start_client(self):
        """Start VPN client"""
        logger.info(f"Connecting to VPN server at {self.host}:{self.port}")
        
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((self.host, self.port))
            
            # Wrap with TLS if enabled
            if self.use_tls:
                # TLS handshake would go here
                pass
            
            self.running = True
            
            # Send test messages
            for i in range(5):
                message = f"Test message {i+1}"
                packet = VPNPacket(message.encode(), self.sequence_counter)
                self.sequence_counter += 1
                
                self._send_packet(client_socket, packet)
                
                # Receive response
                size_data = client_socket.recv(4)
                packet_size = struct.unpack('!I', size_data)[0]
                encrypted_data = b''
                
                while len(encrypted_data) < packet_size:
                    chunk = client_socket.recv(packet_size - len(encrypted_data))
                    encrypted_data += chunk
                
                # Decrypt response
                start_time = time.time()
                decrypted_data = self.crypto.decrypt(encrypted_data)
                self.stats.decryption_time += time.time() - start_time
                
                response_packet = VPNPacket.unpack(decrypted_data)
                logger.info(f"Received: {response_packet.data.decode()}")
                
                self.stats.add_received(len(encrypted_data))
                time.sleep(1)
            
        except Exception as e:
            logger.error(f"Client error: {e}")
        finally:
            client_socket.close()
    
    def print_stats(self):
        """Print performance statistics"""
        stats = self.stats.get_stats()
        print("\n=== VPN Tunnel Statistics ===")
        print(f"Elapsed Time: {stats['elapsed_time']:.2f} seconds")
        print(f"Bytes Sent: {stats['bytes_sent']}")
        print(f"Bytes Received: {stats['bytes_received']}")
        print(f"Packets Sent: {stats['packets_sent']}")
        print(f"Packets Received: {stats['packets_received']}")
        print(f"Send Throughput: {stats['throughput_sent']:.2f} bytes/sec")
        print(f"Receive Throughput: {stats['throughput_received']:.2f} bytes/sec")
        print(f"Avg Encryption Time: {stats['avg_encryption_time']*1000:.2f} ms")
        print(f"Avg Decryption Time: {stats['avg_decryption_time']*1000:.2f} ms")

def main():
    parser = argparse.ArgumentParser(description='Secure VPN Tunnel')
    parser.add_argument('--mode', choices=['server', 'client'], required=True,
                       help='Run as server or client')
    parser.add_argument('--host', default='localhost',
                       help='Server host (default: localhost)')
    parser.add_argument('--port', type=int, default=8080,
                       help='Server port (default: 8080)')
    parser.add_argument('--password', default='defaultpass',
                       help='Encryption password')
    parser.add_argument('--no-tls', action='store_true',
                       help='Disable TLS (use only custom encryption)')
    
    args = parser.parse_args()
    
    tunnel = VPNTunnel(
        is_server=(args.mode == 'server'),
        host=args.host,
        port=args.port,
        password=args.password,
        use_tls=(not args.no_tls)
    )
    
    try:
        if args.mode == 'server':
            tunnel.start_server()
        else:
            tunnel.start_client()
    finally:
        tunnel.print_stats()

if __name__ == '__main__':
    main()
