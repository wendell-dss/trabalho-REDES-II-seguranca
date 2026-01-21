#!/usr/bin/env python3
"""
Cliente de Teste para Servidor ESP32 Anti-DDoS
Focado em requisições GET com variações úteis
"""

import requests
import time
import sys
from datetime import datetime

# Configurações
ESP32_IP = "10.105.139.231"  # ← ALTERE PARA O IP DO SEU ESP32
ESP32_PORT = 80
BASE_URL = f"http://{ESP32_IP}:{ESP32_PORT}"

# Cores
class Colors:
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

def print_header():
    print(f"\n{Colors.CYAN}{'='*60}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}   Cliente de Teste - ESP32 Anti-DDoS{Colors.RESET}")
    print(f"{Colors.CYAN}{'='*60}{Colors.RESET}")
    print(f"Servidor: {Colors.YELLOW}{BASE_URL}{Colors.RESET}\n")

def send_request(path="/", headers=None, show_details=False):
    """Envia requisição GET ao ESP32"""
    url = f"{BASE_URL}{path}"
    
    default_headers = {
        'User-Agent': 'ESP32-Tester/1.0',
        'Accept': '*/*'
    }
    
    if headers:
        default_headers.update(headers)
    
    try:
        start_time = time.time()
        response = requests.get(url, headers=default_headers, timeout=5)
        elapsed = (time.time() - start_time) * 1000
        
        # Status colorido
        if response.status_code == 200:
            status = f"{Colors.GREEN}✓ 200 OK{Colors.RESET}"
        elif response.status_code == 429:
            status = f"{Colors.YELLOW}⚠ 429 BLOQUEADO{Colors.RESET}"
        elif response.status_code == 500:
            status = f"{Colors.RED}✗ 500 Erro{Colors.RESET}"
        elif response.status_code == 404:
            status = f"{Colors.RED}✗ 404 Not Found{Colors.RESET}"
        else:
            status = f"? {response.status_code}"
        
        print(f"{status} ({elapsed:.0f}ms)")
        
        if show_details:
            print(f"\n{Colors.CYAN}{'─'*60}")
            print(f"📤 REQUISIÇÃO:")
            print(f"{'─'*60}{Colors.RESET}")
            print(f"  URL: {url}")
            print(f"  Headers:")
            for key, value in default_headers.items():
                print(f"    {key}: {value}")
            
            print(f"\n{Colors.CYAN}{'─'*60}")
            print(f"📥 RESPOSTA:")
            print(f"{'─'*60}{Colors.RESET}")
            print(f"  Status: {response.status_code} {response.reason}")
            print(f"  Content-Type: {response.headers.get('Content-Type', 'N/A')}")
            print(f"  Tamanho: {len(response.content)} bytes")
            
            if response.text:
                print(f"\n  Body Preview:")
                print(f"{Colors.BLUE}{response.text[:400]}{Colors.RESET}")
                if len(response.text) > 400:
                    print(f"    ... (truncado)")
            
            print(f"{Colors.CYAN}{'─'*60}{Colors.RESET}\n")
        
        return response.status_code
        
    except requests.exceptions.ConnectionError:
        print(f"{Colors.RED}✗ Erro de conexão - ESP32 offline?{Colors.RESET}")
        return -1
    except requests.exceptions.Timeout:
        print(f"{Colors.RED}✗ Timeout{Colors.RESET}")
        return -1
    except Exception as e:
        print(f"{Colors.RED}✗ Erro: {e}{Colors.RESET}")
        return -1

def test_basic():
    """Teste básico - 10 requisições com intervalo"""
    print(f"\n{Colors.BOLD}=== Teste Básico - Anti-DDoS ==={Colors.RESET}")
    print(f"Enviando 10 requisições GET com 500ms de intervalo...\n")
    
    results = {"200": 0, "429": 0, "outros": 0}
    
    for i in range(1, 11):
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] Req {i:2d}/10: ", end="")
        
        status = send_request()
        
        if status == 200:
            results["200"] += 1
        elif status == 429:
            results["429"] += 1
        else:
            results["outros"] += 1
        
        if i < 10:
            time.sleep(0.5)
    
    print(f"\n{Colors.CYAN}{'─'*60}{Colors.RESET}")
    print(f"{Colors.BOLD}Resumo:{Colors.RESET}")
    print(f"  {Colors.GREEN}✓ Aceitas:{Colors.RESET} {results['200']}")
    print(f"  {Colors.YELLOW}⚠ Bloqueadas:{Colors.RESET} {results['429']}")
    print(f"  {Colors.RED}✗ Erros:{Colors.RESET} {results['outros']}")
    print(f"{Colors.CYAN}{'─'*60}{Colors.RESET}\n")

def test_rapid_fire():
    """Ataque rápido - sem delay"""
    print(f"\n{Colors.BOLD}=== Ataque Rápido (SEM DELAY) ==={Colors.RESET}")
    print(f"{Colors.RED}Enviando 20 requisições seguidas...{Colors.RESET}\n")
    
    blocked_at = None
    
    for i in range(1, 21):
        print(f"Ataque {i:2d}/20: ", end="")
        status = send_request()
        
        if status == 429 and blocked_at is None:
            blocked_at = i
    
    if blocked_at:
        print(f"\n{Colors.YELLOW}⚠ Bloqueio detectado na requisição #{blocked_at}{Colors.RESET}")
    else:
        print(f"\n{Colors.GREEN}Nenhum bloqueio detectado{Colors.RESET}")

def test_slow_attack():
    """Ataque lento - 1 req/segundo"""
    print(f"\n{Colors.BOLD}=== Ataque Lento (1 req/seg) ==={Colors.RESET}")
    print(f"Enviando 10 requisições com 1 segundo de intervalo...\n")
    
    for i in range(1, 11):
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"[{timestamp}] Req {i:2d}/10: ", end="")
        send_request()
        
        if i < 10:
            time.sleep(1)

def test_different_paths():
    """Testa rotas diferentes"""
    print(f"\n{Colors.BOLD}=== Teste de Rotas ==={Colors.RESET}\n")
    
    paths = [
        ("/", "Página principal"),
        ("/status", "Status do sistema"),
        ("/api", "API (não existe)"),
        ("/test", "Rota de teste")
    ]
    
    for path, desc in paths:
        print(f"{desc:25s} [{path}]: ", end="")
        send_request(path)
        time.sleep(0.3)

def test_user_agents():
    """Testa com diferentes User-Agents"""
    print(f"\n{Colors.BOLD}=== Teste de User-Agents ==={Colors.RESET}\n")
    
    user_agents = [
        ("Chrome/Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"),
        ("Safari/iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1"),
        ("Firefox/Linux", "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0"),
        ("curl", "curl/8.0.1"),
        ("Python", "Python-requests/2.31.0")
    ]
    
    for name, ua in user_agents:
        print(f"{name:20s}: ", end="")
        send_request(headers={'User-Agent': ua})
        time.sleep(0.3)

def test_status_page():
    """Testa a página de status"""
    print(f"\n{Colors.BOLD}=== Página de Status ==={Colors.RESET}\n")
    print("Aguardando 5 segundos para desbloquear...\n")
    
    for i in range(5, 0, -1):
        print(f"  {i}...", end="", flush=True)
        time.sleep(1)
    
    print("\n\nAcessando /status: ", end="")
    send_request("/status", show_details=True)

def test_burst():
    """Teste de rajada - 5 req rápidas, pausa, repeat"""
    print(f"\n{Colors.BOLD}=== Teste de Rajadas ==={Colors.RESET}")
    print(f"3 rajadas de 5 requisições rápidas (3s entre rajadas)\n")
    
    for rodada in range(1, 4):
        print(f"\n{Colors.CYAN}--- Rajada {rodada}/3 ---{Colors.RESET}")
        
        for i in range(1, 6):
            print(f"  Req {i}/5: ", end="")
            send_request()
            time.sleep(0.1)
        
        if rodada < 3:
            print(f"\n{Colors.BLUE}Aguardando 3 segundos...{Colors.RESET}")
            time.sleep(3)

def test_detailed():
    """Requisição única com detalhes completos"""
    print(f"\n{Colors.BOLD}=== Requisição Detalhada ==={Colors.RESET}\n")
    send_request(show_details=True)

def check_server():
    """Verifica conectividade"""
    print(f"\n{Colors.BOLD}Verificando servidor...{Colors.RESET} ", end="")
    try:
        response = requests.get(BASE_URL, timeout=2)
        print(f"{Colors.GREEN}✓ Online{Colors.RESET}")
        print(f"  IP: {ESP32_IP}")
        print(f"  Porta: {ESP32_PORT}")
        return True
    except:
        print(f"{Colors.RED}✗ Offline ou inacessível{Colors.RESET}")
        print(f"\n{Colors.YELLOW}Verifique:{Colors.RESET}")
        print(f"  • ESP32 conectado ao WiFi?")
        print(f"  • IP correto? (linha 13 do script)")
        print(f"  • Mesma rede do ESP32?\n")
        return False

def interactive_menu():
    """Menu interativo simplificado"""
    if not check_server():
        return
    
    while True:
        print(f"\n{Colors.CYAN}{'─'*60}{Colors.RESET}")
        print(f"{Colors.BOLD}Menu de Testes:{Colors.RESET}")
        print(f"  {Colors.GREEN}1{Colors.RESET} - Teste Básico (10 req, 500ms)")
        print(f"  {Colors.RED}2{Colors.RESET} - Ataque Rápido (20 req, sem delay)")
        print(f"  {Colors.YELLOW}3{Colors.RESET} - Ataque Lento (10 req, 1seg)")
        print(f"  {Colors.BLUE}4{Colors.RESET} - Teste de Rajadas")
        print(f"  {Colors.CYAN}5{Colors.RESET} - Diferentes Rotas")
        print(f"  {Colors.BLUE}6{Colors.RESET} - Diferentes User-Agents")
        print(f"  {Colors.GREEN}7{Colors.RESET} - Página de Status")
        print(f"  {Colors.CYAN}8{Colors.RESET} - Requisição Detalhada")
        print(f"  {Colors.YELLOW}9{Colors.RESET} - Verificar Servidor")
        print(f"  {Colors.RED}0{Colors.RESET} - Sair")
        print(f"{Colors.CYAN}{'─'*60}{Colors.RESET}")
        
        try:
            escolha = input(f"\n{Colors.BOLD}Opção:{Colors.RESET} ").strip()
            
            if escolha == '1':
                test_basic()
            elif escolha == '2':
                test_rapid_fire()
            elif escolha == '3':
                test_slow_attack()
            elif escolha == '4':
                test_burst()
            elif escolha == '5':
                test_different_paths()
            elif escolha == '6':
                test_user_agents()
            elif escolha == '7':
                test_status_page()
            elif escolha == '8':
                test_detailed()
            elif escolha == '9':
                check_server()
            elif escolha == '0':
                print(f"\n{Colors.GREEN}Até logo!{Colors.RESET}\n")
                break
            else:
                print(f"\n{Colors.RED}Opção inválida!{Colors.RESET}")
                
        except KeyboardInterrupt:
            print(f"\n\n{Colors.YELLOW}Interrompido{Colors.RESET}")
            break

def main():
    print_header()
    
    if len(sys.argv) > 1:
        cmd = sys.argv[1].lower()
        
        if not check_server():
            return
        
        if cmd in ['-auto', '--auto']:
            test_basic()
        elif cmd in ['-attack', '--attack']:
            test_rapid_fire()
        elif cmd in ['-slow', '--slow']:
            test_slow_attack()
        elif cmd in ['-burst', '--burst']:
            test_burst()
        elif cmd in ['-status', '--status']:
            test_status_page()
        elif cmd in ['-routes', '--routes']:
            test_different_paths()
        elif cmd in ['-ua', '--user-agents']:
            test_user_agents()
        elif cmd in ['-detail', '--detail']:
            test_detailed()
        else:
            print(f"{Colors.YELLOW}Comandos:{Colors.RESET}")
            print(f"  -auto     : Teste básico")
            print(f"  -attack   : Ataque rápido")
            print(f"  -slow     : Ataque lento")
            print(f"  -burst    : Teste de rajadas")
            print(f"  -status   : Página de status")
            print(f"  -routes   : Testar rotas")
            print(f"  -ua       : Testar User-Agents")
            print(f"  -detail   : Requisição detalhada")
            print(f"  (sem arg) : Menu interativo\n")
    else:
        interactive_menu()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}Programa interrompido{Colors.RESET}\n")
        sys.exit(0)