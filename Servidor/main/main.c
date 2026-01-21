#include <string.h>
#include <sys/socket.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "esp_http_server.h"
#include "esp_timer.h"
#include "lwip/err.h"
#include "lwip/sys.h"
#include "lwip/icmp.h"
#include "lwip/ip.h"

// Configurações WiFi
#define WIFI_SSID      "wendy"
#define WIFI_PASS      "vaivai2903"
#define MAX_RETRY      10

// Configurações Anti-DDoS
#define LIMIT_REQUESTS     5
#define TIME_WINDOW_MS     5000
#define BLOCK_DURATION_MS  60000
#define MAX_CLIENTS        20
#define ICMP_LIMIT_REQUESTS    5      // Máximo de pings
#define ICMP_TIME_WINDOW_MS    5000   // Janela de tempo
#define ICMP_BLOCK_DURATION_MS 30000  // Tempo de bloqueio

// Estrutura para rastreamento de pings
typedef struct {
    uint32_t ip;
    int64_t last_ping_time;
    int ping_count;
    bool ping_blocked;
    int64_t ping_block_time;
} ping_tracker_t;

static ping_tracker_t ping_clients[MAX_CLIENTS];
static int ping_client_count = 0;

static const char *TAG = "WEBSERVER_DDOS";

// Estrutura para rastreamento de clientes
typedef struct {
    uint32_t ip;
    int64_t last_request_time;
    int request_count;
    bool blocked;
    int64_t block_time;
} client_tracker_t;

static client_tracker_t clients[MAX_CLIENTS];
static int client_count = 0;

// Macro para formatar IP
#define IP_FORMAT(ip) \
    (unsigned int)((ip) & 0xFF), \
    (unsigned int)(((ip) >> 8) & 0xFF), \
    (unsigned int)(((ip) >> 16) & 0xFF), \
    (unsigned int)(((ip) >> 24) & 0xFF)

// Função para obter tempo atual em milissegundos
static int64_t get_time_ms(void) {
    return esp_timer_get_time() / 1000;
}

// Função para limpar entradas antigas
static void cleanup_old_entries(void) {
    int64_t current_time = get_time_ms();
    
    for (int i = 0; i < client_count; i++) {
        // Remove clientes inativos
        if (current_time - clients[i].last_request_time > TIME_WINDOW_MS * 2) {
            for (int j = i; j < client_count - 1; j++) {
                clients[j] = clients[j + 1];
            }
            client_count--;
            i--;
        }
        // Desbloqueia IPs após o tempo de bloqueio
        else if (clients[i].blocked && 
                 (current_time - clients[i].block_time > BLOCK_DURATION_MS)) {
            clients[i].blocked = false;
            ESP_LOGI(TAG, "IP desbloqueado: %u.%u.%u.%u",
                     IP_FORMAT(clients[i].ip));
        }
    }
	
	// Limpa clientes PING
	for (int i = 0; i < ping_client_count; i++) {
	    if (current_time - ping_clients[i].last_ping_time > ICMP_TIME_WINDOW_MS * 2) {
	        for (int j = i; j < ping_client_count - 1; j++) {
	            ping_clients[j] = ping_clients[j + 1];
	        }
	        ping_client_count--;
	        i--;
	    }
	}
	
}

// Função para encontrar ou criar cliente de ping
static ping_tracker_t* find_or_create_ping_client(uint32_t ip) {
    int64_t current_time = get_time_ms();
    
    // Procura cliente existente
    for (int i = 0; i < ping_client_count; i++) {
        if (ping_clients[i].ip == ip) {
            return &ping_clients[i];
        }
    }
    
    // Cria novo cliente se houver espaço
    if (ping_client_count < MAX_CLIENTS) {
        ping_clients[ping_client_count].ip = ip;
        ping_clients[ping_client_count].last_ping_time = current_time;
        ping_clients[ping_client_count].ping_count = 0;
        ping_clients[ping_client_count].ping_blocked = false;
        ping_clients[ping_client_count].ping_block_time = 0;
        return &ping_clients[ping_client_count++];
    }
    
    return NULL;
}

// Verifica rate limit de ping
static bool check_ping_rate_limit(uint32_t ip) {
    int64_t current_time = get_time_ms();
    ping_tracker_t *client = find_or_create_ping_client(ip);
    
    if (client == NULL) {
        return false;
    }
    
    // Verifica se está bloqueado
    if (client->ping_blocked) {
        // Verifica se já pode desbloquear
        if (current_time - client->ping_block_time >= ICMP_BLOCK_DURATION_MS) {
            ESP_LOGI(TAG, "Desbloqueando PING de %u.%u.%u.%u", 
                     IP_FORMAT(ip));
            client->ping_blocked = false;
            client->ping_count = 0;
        } else {
            ESP_LOGW(TAG, "PING BLOQUEADO de: %u.%u.%u.%u", 
                     IP_FORMAT(ip));
            return false;
        }
    }
    
    // Incrementa contador
    client->ping_count++;
    
    ESP_LOGI(TAG, "PING de %u.%u.%u.%u: %d/%d", 
             IP_FORMAT(ip), client->ping_count, ICMP_LIMIT_REQUESTS);
    
    // Verifica se excedeu o limite
    if (client->ping_count > ICMP_LIMIT_REQUESTS) {
        client->ping_blocked = true;
        client->ping_block_time = current_time;
        ESP_LOGW(TAG, "ATAQUE PING DETECTADO de: %u.%u.%u.%u (%d pings)",
                 IP_FORMAT(ip), client->ping_count);
        return false;
    }
    
    return true;
}

// Hook customizado para ICMP (ping)
static u8_t custom_icmp_filter(struct pbuf *p, struct netif *inp) {
    struct ip_hdr *iphdr = (struct ip_hdr *)p->payload;
    uint32_t src_ip = iphdr->src.addr;
    
    // Verifica rate limit
    if (!check_ping_rate_limit(src_ip)) {
        // Bloqueia o ping (descarta o pacote)
        return 1; // 1 = descartar
    }
    
    return 0; // 0 = aceitar
}

// Função para encontrar ou criar cliente
static client_tracker_t* find_or_create_client(uint32_t ip) {
    int64_t current_time = get_time_ms();
    
    // Procura cliente existente
    for (int i = 0; i < client_count; i++) {
        if (clients[i].ip == ip) {
            return &clients[i];
        }
    }
    
    // Cria novo cliente se houver espaço
    if (client_count < MAX_CLIENTS) {
        clients[client_count].ip = ip;
        clients[client_count].last_request_time = current_time;
        clients[client_count].request_count = 0;
        clients[client_count].blocked = false;
        clients[client_count].block_time = 0;
        return &clients[client_count++];
    }
    
    return NULL;
}

// Verifica rate limit
static bool check_rate_limit(uint32_t ip) {
    int64_t current_time = get_time_ms();
    client_tracker_t *client = find_or_create_client(ip);
    
    if (client == NULL) {
        return false;
    }
    
    // Verifica se está bloqueado
    if (client->blocked) {
        // Verifica se já pode desbloquear
        if (current_time - client->block_time >= BLOCK_DURATION_MS) {
            ESP_LOGI(TAG, "Desbloqueando %u.%u.%u.%u após %lld ms", 
                     IP_FORMAT(ip), current_time - client->block_time);
            client->blocked = false;
            client->request_count = 0;
        } else {
            ESP_LOGW(TAG, "IP BLOQUEADO tentou acessar: %u.%u.%u.%u", 
                     IP_FORMAT(ip));
            return false;
        }
    }
    
    // Incrementa contador (sem resetar por tempo)
    client->request_count++;
    
    ESP_LOGI(TAG, "Cliente %u.%u.%u.%u: requisicao %d/%d", 
             IP_FORMAT(ip), client->request_count, LIMIT_REQUESTS);
    
    // Verifica se excedeu o limite
    if (client->request_count > LIMIT_REQUESTS) {
        client->blocked = true;
        client->block_time = current_time;
        ESP_LOGW(TAG, "ATAQUE DETECTADO de: %u.%u.%u.%u (%d requisicoes TOTAL)",
                 IP_FORMAT(ip), client->request_count);
        return false;
    }
    
    return true;
}

// Função auxiliar para obter IP do cliente - COM DEBUG
static uint32_t get_client_ip(httpd_req_t *req) {
    int sockfd = httpd_req_to_sockfd(req);
    
    if (sockfd < 0) {
        return 0;
    }

    struct sockaddr_storage addr; // Estrutura que suporta IPv4 e IPv6
    socklen_t addr_size = sizeof(addr);
    
    if (getpeername(sockfd, (struct sockaddr *)&addr, &addr_size) < 0) {
        ESP_LOGE(TAG, "Erro no getpeername");
        return 0;
    }

    // Se for IPv4 puro
    if (addr.ss_family == AF_INET) {
        struct sockaddr_in *s = (struct sockaddr_in *)&addr;
        return s->sin_addr.s_addr;
    }
    // Se for IPv6 (muito comum no ESP32 mesmo em redes IPv4)
    else if (addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&addr;
        
        // Verifica se é um endereço IPv4 mapeado em IPv6 (ex: ::ffff:192.168.1.5)
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            // Extrai os últimos 4 bytes que correspondem ao IPv4
            // Nota: s6_addr32 pode não estar definido dependendo da versão do IDF, 
            // então usamos o array de bytes ou a macro apropriada.
            uint32_t ipv4_part = s6->sin6_addr.un.u32_addr[3];
            return ipv4_part;
        }
    }

    return 0;
}

// Handler da página principal - COM DEBUG
static esp_err_t root_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, ">>> root_handler CHAMADO <<<");
    
    uint32_t client_ip = get_client_ip(req);
    
    if (client_ip == 0) {
        ESP_LOGE(TAG, "ERRO: IP é 0, enviando 500");
        httpd_resp_send_500(req);
        return ESP_FAIL;
    }
    
    ESP_LOGI(TAG, "IP do cliente: %u.%u.%u.%u", IP_FORMAT(client_ip));
    
    // Verifica rate limit
    if (!check_rate_limit(client_ip)) {
        const char *blocked_html = 
            "<html><body style='font-family:Arial;text-align:center;padding:50px;'>"
            "<h1 style='color:red;'>Acesso Bloqueado</h1>"
            "<p>Muitas requisicoes detectadas!</p>"
            "<p>Voce foi temporariamente bloqueado.</p>"
            "</body></html>";
        
        httpd_resp_set_status(req, "429 Too Many Requests");
        httpd_resp_set_type(req, "text/html");
        httpd_resp_send(req, blocked_html, strlen(blocked_html));
        return ESP_OK;
    }
    
    // Resposta de sucesso
    char response[1024];
    int len = snprintf(response, sizeof(response),
        "<html><head><meta charset='UTF-8'></head>"
        "<body style='font-family:Arial;text-align:center;padding:50px;'>"
        "<h1 style='color:green;'>Servidor ESP32 Protegido</h1>"
        "<p>Bem-vindo ao servidor com proteção anti-DDoS!</p>"
        "<p><strong>Seu IP:</strong> %u.%u.%u.%u</p>"
        "<p>Sistema ativo: máximo %d requisições a cada %d segundos.</p>"
		"<hr>"
		"<p><a href='/status' style='color:#0066cc;text-decoration:none;font-weight:bold;'>"
		"Ver Status do Sistema"
		"</a></p>"
		"</body></html>"
        "</body></html>",
        IP_FORMAT(client_ip), LIMIT_REQUESTS, TIME_WINDOW_MS/1000);
    
    ESP_LOGI(TAG, "Resposta gerada (%d bytes)", len);
    
    if (len < 0 || len >= sizeof(response)) {
        ESP_LOGE(TAG, "ERRO ao gerar resposta! len=%d", len);
        httpd_resp_send_500(req);
        return ESP_FAIL;
    }
    
    httpd_resp_set_type(req, "text/html");
    esp_err_t err = httpd_resp_send(req, response, strlen(response));
    
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "ERRO ao enviar resposta! err=%d", err);
        return ESP_FAIL;
    }
    
    ESP_LOGI(TAG, "Acesso permitido: %u.%u.%u.%u", IP_FORMAT(client_ip));
    return ESP_OK;
}

// Handler da página de status
static esp_err_t status_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, ">>> status_handler CHAMADO <<<");
    
    uint32_t client_ip = get_client_ip(req);
    
    if (client_ip == 0) {
        httpd_resp_send_500(req);
        return ESP_FAIL;
    }
    
//    if (!check_rate_limit(client_ip)) {
//        httpd_resp_set_status(req, "429 Too Many Requests");
//        httpd_resp_sendstr(req, "Muitas requisicoes!");
//        return ESP_OK;
//    }
    
    char response[2048];
    int len = snprintf(response, sizeof(response),
        "<html><head><meta charset='UTF-8'></head>"
        "<body style='font-family:monospace;padding:20px;'>"
        "<h2>Status do Sistema Anti-DDoS</h2>"
        
        "<h3>HTTP</h3>"
        "<p><strong>Clientes HTTP rastreados:</strong> %d</p>"
        "<p><strong>Memoria livre:</strong> %lu bytes</p>"
        "<h4>Clientes HTTP Ativos:</h4><ul>",
        client_count, (unsigned long)esp_get_free_heap_size());
    
    for (int i = 0; i < client_count && len < sizeof(response) - 500; i++) {
        len += snprintf(response + len, sizeof(response) - len,
            "<li>%u.%u.%u.%u - %d req. HTTP %s</li>",
            IP_FORMAT(clients[i].ip), 
            clients[i].request_count,
            clients[i].blocked ? "<span style='color:red;'>[BLOQUEADO]</span>" : "");
    }
    
//    len += snprintf(response + len, sizeof(response) - len,
//        "</ul><hr>"
//        "<h3>ICMP (Ping)</h3>"
//        "<p><strong>Clientes PING rastreados:</strong> %d</p>"
//        "<h4>Clientes PING Ativos:</h4><ul>",
//        ping_client_count);
    
//	int max_clients_to_show = (client_count < 15) ? client_count : 15;  // Limita a 15
//	for (int i = 0; i < max_clients_to_show && len < sizeof(response) - 500; i++) {
//        len += snprintf(response + len, sizeof(response) - len,
//            "<li>%u.%u.%u.%u - %d pings %s</li>",
//            IP_FORMAT(ping_clients[i].ip), 
//            ping_clients[i].ping_count,
//            ping_clients[i].ping_blocked ? "<span style='color:red;'>[BLOQUEADO]</span>" : "");
//    }
    
    len += snprintf(response + len, sizeof(response) - len,
        "</ul><hr><p><a href='/'>Voltar</a></p></body></html>");
    
    httpd_resp_set_type(req, "text/html");
    httpd_resp_send(req, response, len);
    return ESP_OK;
}

// Tarefa de limpeza periódica
static void cleanup_task(void *pvParameters) {
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(10000));
        cleanup_old_entries();
    }
}

// Inicializa o servidor HTTP
static httpd_handle_t start_webserver(void) {
    httpd_handle_t server = NULL;
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.max_open_sockets = 7;
    config.lru_purge_enable = true;
    
    ESP_LOGI(TAG, "Iniciando servidor na porta: '%d'", config.server_port);
    if (httpd_start(&server, &config) == ESP_OK) {
        httpd_uri_t root = {
            .uri       = "/",
            .method    = HTTP_GET,
            .handler   = root_handler,
            .user_ctx  = NULL
        };
        httpd_register_uri_handler(server, &root);
        
        httpd_uri_t status = {
            .uri       = "/status",
            .method    = HTTP_GET,
            .handler   = status_handler,
            .user_ctx  = NULL
        };
        httpd_register_uri_handler(server, &status);
        
        return server;
    }
    
    ESP_LOGE(TAG, "Erro ao iniciar servidor!");
    return NULL;
}

// Event handler WiFi
static void wifi_event_handler(void* arg, esp_event_base_t event_base,
                                int32_t event_id, void* event_data) {
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGI(TAG, "Reconectando ao WiFi...");
        esp_wifi_connect();
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*) event_data;
        ESP_LOGI(TAG, "IP obtido: " IPSTR, IP2STR(&event->ip_info.ip));
        start_webserver();
        xTaskCreate(cleanup_task, "cleanup_task", 4096, NULL, 5, NULL);
    }
}

// Inicializa WiFi
static void wifi_init_sta(void) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    
    esp_event_handler_instance_t instance_any_id;
    esp_event_handler_instance_t instance_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler,
                                                        NULL,
                                                        &instance_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT,
                                                        IP_EVENT_STA_GOT_IP,
                                                        &wifi_event_handler,
                                                        NULL,
                                                        &instance_got_ip));
    
    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    
    ESP_LOGI(TAG, "WiFi inicializado. Conectando...");
}

void app_main(void) {
    ESP_LOGI(TAG, "\n=== ESP32 WebServer Anti-DDoS (ESP-IDF) ===\n");
    
    // Inicializa NVS
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    
    // Inicializa WiFi
    wifi_init_sta();
}