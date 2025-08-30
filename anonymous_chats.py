import socket
import threading
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
import sys
import time

# Terminal color codes for dark hacker style
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    DARKBG = '\033[40m'
    GREEN = '\033[32m'
    BLACK = '\033[30m'
    CYAN = '\033[36m'

def print_hacker_banner():
    banner = f"""
{Colors.GREEN}
    ██╗    ██╗███╗   ██╗███╗   ██╗███╗   ██╗██╗███╗   ██╗███████╗
    ██║    ██║████╗  ██║████╗  ██║████╗  ██║██║████╗  ██║██╔════╝
    ██║ █╗ ██║██╔██╗ ██║██╔██╗ ██║██╔██╗ ██║██║██╔██╗ ██║█████╗  
    ██║███╗██║██║╚██╗██║██║╚██╗██║██║╚██╗██║██║██║╚██╗██║██╔══╝  
    ╚███╔███╔╝██║ ╚████║██║ ╚████║██║ ╚████║██║██║ ╚████║███████╗
     ╚══╝╚══╝ ╚═╝  ╚═══╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝╚══════╝
{Colors.ENDC}
    """
    print(banner)

def loading_animation(message, duration=2):
    for _ in range(duration * 3):
        for c in '|/-\\':
            sys.stdout.write(f'\r{Colors.CYAN}{message} {c}{Colors.ENDC}')
            sys.stdout.flush()
            time.sleep(0.2)
    print('\r', end='')

def input_id_port(prompt_id="Enter 10-digit chat number: ", prompt_port="Enter port: "):
    while True:
        user_id = input(f"{Colors.OKCYAN}{prompt_id}{Colors.ENDC}")
        if user_id.isdigit() and len(user_id) == 10:
            break
        else:
            print(f"{Colors.FAIL}Invalid ID. Must be exactly 10 digits.{Colors.ENDC}")
    while True:
        try:
            port = int(input(f"{Colors.OKCYAN}{prompt_port}{Colors.ENDC}"))
            if 1024 <= port <= 65535:
                break
            else:
                print(f"{Colors.FAIL}Port must be between 1024 and 65535.{Colors.ENDC}")
        except ValueError:
            print(f"{Colors.FAIL}Invalid port number.{Colors.ENDC}")
    return user_id, port

def exchange_keys(conn, is_host, public_key, private_key):
    if is_host:
        conn.sendall(public_key)
        peer_public_key = RSA.import_key(conn.recv(4096))
        aes_key = get_random_bytes(16)
        cipher_rsa = PKCS1_OAEP.new(peer_public_key)
        enc_aes_key = cipher_rsa.encrypt(aes_key)
        conn.sendall(enc_aes_key)
    else:
        peer_public_key = RSA.import_key(conn.recv(4096))
        conn.sendall(public_key)
        enc_aes_key = conn.recv(4096)
        cipher_rsa = PKCS1_OAEP.new(private_key)
        aes_key = cipher_rsa.decrypt(enc_aes_key)
    return aes_key

def chat(conn, aes_key):
    def receive():
        while True:
            try:
                data = conn.recv(4096)
                if data:
                    nonce = data[:16]
                    tag = data[16:32]
                    ciphertext = data[32:]
                    decipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
                    message = decipher.decrypt_and_verify(ciphertext, tag)
                    print(f"\n{Colors.GREEN}[Anonymous]>>> {message.decode()}{Colors.ENDC}")
            except Exception:
                print(f"\n{Colors.FAIL}Disconnected or decryption error.{Colors.ENDC}")
                break

    threading.Thread(target=receive, daemon=True).start()

    while True:
        text = input(f"{Colors.CYAN}[You]>>> {Colors.ENDC}")
        if text.strip() == "":
            print(f"{Colors.WARNING}Type something or Ctrl+C to exit.{Colors.ENDC}")
            continue
        cipher = AES.new(aes_key, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(text.encode())
        conn.sendall(cipher.nonce + tag + ciphertext)

def main():
    print_hacker_banner()
    print(f"{Colors.GREEN}Welcome to ANONYMOUS CHATS{Colors.ENDC}")
    print(f"{Colors.OKBLUE}1. CREATE YOUR CHAT\n2. JOIN CHAT{Colors.ENDC}")
    mode = input(f"{Colors.OKCYAN}Choose an option (1 or 2): {Colors.ENDC}")
    if mode not in ['1', '2']:
        print(f"{Colors.FAIL}Invalid option. Exiting.{Colors.ENDC}")
        return

    user_id, port = input_id_port()

    key_pair = RSA.generate(2048)
    private_key = key_pair
    public_key = key_pair.publickey().export_key()

    if mode == '1':
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
            server_socket.bind(('', port))
            server_socket.listen(1)
            print(f"{Colors.OKGREEN}Waiting for someone to join your chat...{Colors.ENDC}")
            conn, addr = server_socket.accept()
            print(f"{Colors.OKGREEN}Chat connected with {addr[0]}{Colors.ENDC}")
            with conn:
                aes_key = exchange_keys(conn, True, public_key, private_key)
                chat(conn, aes_key)

    else:
        peer_ip = input(f"{Colors.OKCYAN}Enter the 10-digit chat number or IP address to join: {Colors.ENDC}")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
                # Assuming user enters IP; can add DNS or mapping to ID logic later
                client_socket.connect((peer_ip, port))
                aes_key = exchange_keys(client_socket, False, public_key, private_key)
                chat(client_socket, aes_key)
        except Exception as e:
            print(f"{Colors.FAIL}Failed to connect: {e}{Colors.ENDC}")

if __name__ == '__main__':
    main()
