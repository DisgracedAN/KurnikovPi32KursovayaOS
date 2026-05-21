// winsockapp.cpp : Этот файл содержит функцию "main". Здесь начинается и заканчивается выполнение программы.
//
#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include<winsock2.h>
#include <windows.h>
#include <conio.h>
#include <libpq-fe.h>
#include<time.h>

PGconn* db_conn = NULL;
#define PORT 1234
#define BUFFER_SIZE 1024
#define MAX_CLIENTS 10 
#define MAX_LOGIN 100
#define MAX_PASSWORD 100 
#define MAX_USERS 20
#define MAX_CENSORED_WORDS 100
#define MAX_LOGIN_ATTEMPTS 3
#define BLOCK_TIME 30

char* censored_words[MAX_CENSORED_WORDS];
int censored_count = 0;


// Глобальные переменные для клиента
static int in_chat = 0;
static char current_partner[MAX_LOGIN] = { 0 };
static char** message_history = NULL;
static int history_count = 0;
static CRITICAL_SECTION cs;
static volatile int need_enter_chat = 0;      // запрос на вход в чат
static char pending_partner[MAX_LOGIN] = { 0 }; // имя собеседника

static char** pending_history = NULL;
static int pending_history_count = 0;



typedef struct {
    char login[MAX_LOGIN];
    char password[MAX_PASSWORD];
}User;

//Отправленные сообщения
typedef struct PendingMsg {
    char sender[MAX_LOGIN];
    char message[BUFFER_SIZE];
    struct PendingMsg* next;
} PendingMsg;
PendingMsg* pending_list = NULL;
CRITICAL_SECTION pending_cs;

typedef struct {
    char login[MAX_LOGIN];
    int user_id;               // ID в БД
    int authorized;
    SOCKET socket;
    int client_id;
    int in_chat;
    char chat_partner[MAX_LOGIN];
} Client;


typedef struct {
    SOCKET client_sock;
    int client_id;
    Client* clients;
    int* client_count;
}ThreadData;

void init_censored_words() {   
    censored_words[censored_count++] = _strdup("job");
    censored_words[censored_count++] = _strdup("badword1");
    censored_words[censored_count++] = _strdup("badword2");
    censored_words[censored_count++] = _strdup("badword3");
}

typedef struct {
    char login[MAX_LOGIN];
    int fail_count;
    time_t last_fail_time;
} LoginAttempt;

LoginAttempt login_attempts[MAX_CLIENTS];
int login_attempts_count = 0;
CRITICAL_SECTION login_attempts_cs;

void censor_message(char* message) {
    if (!message || censored_count == 0) return;

    // Проходим по каждому слову из списка
    for (int w = 0; w < censored_count; w++) {
        const char* word = censored_words[w];
        int word_len = (int)strlen(word);
        if (word_len == 0) continue;

        char* pos = message;
        while ((pos = strstr(pos, word)) != NULL) {
            // Проверяем границы слова: символ перед pos (если не начало) должен быть не буквой/цифрой
            int left_ok = (pos == message) || !isalnum((unsigned char)*(pos - 1));
            // Символ после pos+word_len (если не конец строки) должен быть не буквой/цифрой
            char after_char = *(pos + word_len);
            int right_ok = (after_char == '\0') || !isalnum((unsigned char)after_char);

            if (left_ok && right_ok) {
                // Заменяем слово звёздочками
                for (int i = 0; i < word_len; i++) {
                    pos[i] = '*';
                }
            }
            // Переходим на следующий символ после позиции, чтобы не зациклиться
            pos++;
        }
    }
}


void init_login_attempts() {
    InitializeCriticalSection(&login_attempts_cs);
    login_attempts_count = 0;
}

LoginAttempt* find_attempt(const char* login) {
    for (int i = 0; i < login_attempts_count; i++) {
        if (strcmp(login_attempts[i].login, login) == 0)
            return &login_attempts[i];
    }
    return NULL;
}

int is_blocked(const char* login) {
    EnterCriticalSection(&login_attempts_cs);
    LoginAttempt* a = find_attempt(login);
    int blocked = 0;
    if (a && a->fail_count >= MAX_LOGIN_ATTEMPTS) {
        if (time(NULL) - a->last_fail_time < BLOCK_TIME)
            blocked = 1;
        else
            a->fail_count = 0;   // таймаут истёк, сброс
    }
    LeaveCriticalSection(&login_attempts_cs);
    return blocked;
}

void reset_attempt(const char* login) {
    EnterCriticalSection(&login_attempts_cs);
    LoginAttempt* a = find_attempt(login);
    if (a) a->fail_count = 0;
    LeaveCriticalSection(&login_attempts_cs);
}

void record_failed_attempt(const char* login) {
    EnterCriticalSection(&login_attempts_cs);
    LoginAttempt* a = find_attempt(login);
    if (!a) {
        if (login_attempts_count < MAX_CLIENTS) {
            a = &login_attempts[login_attempts_count++];
            strcpy(a->login, login);
            a->fail_count = 0;
        }
        else {
            LeaveCriticalSection(&login_attempts_cs);
            return;
        }
    }
    a->fail_count++;
    a->last_fail_time = time(NULL);
    LeaveCriticalSection(&login_attempts_cs);
}

// Инициализация БД
int init_database() {
    
    const char* conninfo = "host=localhost port=5432 dbname=chat_app user=postgres password=QuasWexExort2231";
    db_conn = PQconnectdb(conninfo);
    if (PQstatus(db_conn) != CONNECTION_OK) {
        fprintf(stderr, "Ошибка подключения к БД: %s\n", PQerrorMessage(db_conn));
        return 0;
    }
    printf("Подключение к PostgreSQL успешно!\n");
    return 1;
}

char* escape_string(const char* src) {
    if (!src) return NULL;
    size_t len = strlen(src) * 2 + 1;
    char* dst = (char*)malloc(len);
    if (!dst) return NULL;
    int error = 0;
    PQescapeStringConn(db_conn, dst, src, strlen(src), &error);
    if (error) { free(dst); return NULL; }
    return dst;
}

void free_history() {
    EnterCriticalSection(&cs);
    for (int i = 0;i < history_count;i++) {
        free(message_history[i]);
    }
    free(message_history);
    message_history = NULL;
    history_count = 0;
    LeaveCriticalSection(&cs);
}

void add_to_history(const char* msg) {
    EnterCriticalSection(&cs);
    char** new_memory = (char**)realloc(message_history, (history_count + 1) * sizeof(char*));
    if (new_memory == NULL) { LeaveCriticalSection(&cs);return; }
    message_history = new_memory;
    message_history[history_count] = _strdup(msg);
    history_count++;
    LeaveCriticalSection(&cs);
}

void draw_chat_window() {
    system("cls");//clear screen
    printf("=== Чат с %s ===\n", current_partner);
    printf("Команды: 'stop' - выйти из чата\n");
    printf("========================================\n");

    EnterCriticalSection(&cs);
    for (int i = 0; i < history_count; i++) {
        printf("%s\n", message_history[i]);
    }
    LeaveCriticalSection(&cs);

    printf("========================================\n");
    printf("> ");
    fflush(stdout);
}

void enter_chat_mode(const char* partner) {
    FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE));
    strcpy(current_partner, partner);
    in_chat = 1;
    free_history();

    // Добавляем накопленную историю
    for (int i = 0; i < pending_history_count; i++) {
        add_to_history(pending_history[i]);
        free(pending_history[i]);
    }
    free(pending_history);
    pending_history = NULL;
    pending_history_count = 0;

    draw_chat_window();
}
void masked_input(char* output, int max_len, const char* prompt) {
    printf("%s", prompt);
    fflush(stdout);
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode, read;
    INPUT_RECORD ir[128];
    GetConsoleMode(hStdin, &mode);
    SetConsoleMode(hStdin, ENABLE_PROCESSED_INPUT);
    int i = 0;
    while (i < max_len - 1) {
        ReadConsoleInput(hStdin, ir, 128, &read);
        for (DWORD j = 0; j < read; j++) {
            if (ir[j].EventType == KEY_EVENT && ir[j].Event.KeyEvent.bKeyDown) {
                char c = ir[j].Event.KeyEvent.uChar.AsciiChar;
                if (c == '\r') {
                    output[i] = '\0';
                    printf("\n");
                    SetConsoleMode(hStdin, mode);
                    return;
                }
                else if (c == '\b') {
                    if (i > 0) {
                        i--;
                        printf("\b \b");
                    }
                }
                else if (c >= 32 && c <= 126) {
                    output[i] = c;
                    i++;
                    printf("*");
                }
            }
        }
    }
    output[i] = '\0';
    SetConsoleMode(hStdin, mode);
}



int register_user(const char* login, const char* password) {
    char* esc_login = escape_string(login);
    char* esc_pass = escape_string(password);
    if (!esc_login || !esc_pass) {
        if (esc_login) free(esc_login);
        if (esc_pass) free(esc_pass);
        return 0;
    }
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "INSERT INTO app_users (login, password) VALUES ('%s', '%s')",
        esc_login, esc_pass);
    free(esc_login);
    free(esc_pass);
    PGresult* res = PQexec(db_conn, sql);
    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        fprintf(stderr, "Ошибка регистрации: %s\n", PQerrorMessage(db_conn));
        PQclear(res);
        return 0;
    }
    PQclear(res);
    return 1;
}

int authenticate_user(const char* login, const char* password, int* user_id) {
    char* esc_login = escape_string(login);
    if (!esc_login) return 0;
    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT id, password FROM app_users WHERE login = '%s'", esc_login);
    free(esc_login);
    PGresult* res = PQexec(db_conn, sql);
    if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
        PQclear(res);
        return 0;
    }
    const char* stored_pass = PQgetvalue(res, 0, 1);
    int ok = (strcmp(password, stored_pass) == 0);
    if (ok) *user_id = atoi(PQgetvalue(res, 0, 0));
    PQclear(res);
    return ok;
}

int get_user_id_by_login(const char* login) {
    char* esc = escape_string(login);
    if (!esc) return -1;
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT id FROM app_users WHERE login = '%s'", esc);
    free(esc);
    PGresult* res = PQexec(db_conn, sql);
    if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
        PQclear(res);
        return -1;
    }
    int id = atoi(PQgetvalue(res, 0, 0));
    PQclear(res);
    return id;
}

void save_message(int sender_id, int receiver_id, const char* message) {
    char* esc_msg = escape_string(message);
    if (!esc_msg) return;
    char sql[2048];
    snprintf(sql, sizeof(sql),
        "INSERT INTO app_messages (sender_id, receiver_id, message) VALUES (%d, %d, '%s')",
        sender_id, receiver_id, esc_msg);
    free(esc_msg);
    PGresult* res = PQexec(db_conn, sql);
    if (PQresultStatus(res) != PGRES_COMMAND_OK)
        fprintf(stderr, "Ошибка сохранения сообщения: %s\n", PQerrorMessage(db_conn));
    PQclear(res);
}

void send_chat_history(SOCKET sock, int user1_id, int user2_id) {
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "SELECT sender_id, message, sent_at FROM app_messages "
        "WHERE (sender_id = %d AND receiver_id = %d) OR (sender_id = %d AND receiver_id = %d) "
        "ORDER BY sent_at ASC LIMIT 200",
        user1_id, user2_id, user2_id, user1_id);
    PGresult* res = PQexec(db_conn, sql);
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        PQclear(res);
        return;
    }
    int rows = PQntuples(res);
    for (int i = 0; i < rows; i++) {
        int sender = atoi(PQgetvalue(res, i, 0));
        const char* msg = PQgetvalue(res, i, 1);
        const char* time = PQgetvalue(res, i, 2);   // "YYYY-MM-DD HH:MM:SS.микросекунды"
        // Создаём изменяемую копию сообщения
        char buffer_msg[BUFFER_SIZE];
        strncpy(buffer_msg, msg, BUFFER_SIZE - 1);
        buffer_msg[BUFFER_SIZE - 1] = '\0';

        // Цензурируем запрещённые слова
        censor_message(buffer_msg);
        int year, month, day, hour, min;
        sscanf(time, "%d-%d-%d %d:%d", &year, &month, &day, &hour, &min);
        char formatted_time[20];
        snprintf(formatted_time, sizeof(formatted_time), "%02d-%02d-%04d %02d:%02d",
            day, month, year, hour, min);
        char line[BUFFER_SIZE];
        snprintf(line, sizeof(line), "[%s] %s: %s",
            formatted_time,
            (sender == user1_id ? "Вы" : "Собеседник"),
            buffer_msg);   // используем цензурированную копию
        send(sock, line, strlen(line) + 1, 0);
    }
    PQclear(res);
    printf("Отправка истории клиенту: %d строк\n", rows);
}
int perform_login(SOCKET sock) {
    char buf[BUFFER_SIZE];
    char login[50], pass[50];
    while (1) {
        memset(buf, 0, BUFFER_SIZE);
        int ret = recv(sock, buf, BUFFER_SIZE, 0);
        if (ret <= 0) {
            printf("Соединение разорвано.\n");
            return 0;
        }
        printf("%s", buf);   // Выводим подсказку сервера (Логин: / Пароль: / ошибку)
        if (strncmp(buf, "OK", 2) == 0) {
            return 1;        // Успешный вход
        }
        if (strstr(buf, "заблокирован") || strstr(buf, "Превышено")) {
            return 0;        // Блокировка
        }
        if (strstr(buf, "Логин:")) {
            fgets(login, 50, stdin);
            login[strcspn(login, "\n")] = 0;
            send(sock, login, strlen(login) + 1, 0);
        }
        else if (strstr(buf, "Пароль:")) {
            masked_input(pass, 50, "");   
            send(sock, pass, strlen(pass) + 1, 0);
        }       
    }
}

int client_register(SOCKET sock) {
    char buf[BUFFER_SIZE];
    char login[50], pass1[50], pass2[50];

    // Логин
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);                     // "Логин: "
    fgets(login, 50, stdin);
    login[strcspn(login, "\n")] = 0;
    send(sock, login, strlen(login) + 1, 0);

    //  Ответ сервера: либо "Логин занят", либо "Пароль: "
    recv(sock, buf, BUFFER_SIZE, 0);
    if (strstr(buf, "занят")) {
        printf("%s", buf);
        return 0;
    }
    
    masked_input(pass1, 50, buf);          // печатает "Пароль: " и звёздочки
    send(sock, pass1, strlen(pass1) + 1, 0);

    // Подтверждение пароля
    recv(sock, buf, BUFFER_SIZE, 0);       
    masked_input(pass2, 50, buf);
    send(sock, pass2, strlen(pass2) + 1, 0);

    // Результат регистрации
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);
    if (strstr(buf, "успешна") == NULL) return 0;

    // После регистрации сервер автоматически выполняет вход и присылает "OK" или ошибку
    recv(sock, buf, BUFFER_SIZE, 0);
    return (strcmp(buf, "OK\n") == 0);
}

void send_clients_list(SOCKET client_sock, Client* clients, int clients_counter, char* current_user) {
    char buffer[BUFFER_SIZE * 2];
    memset(buffer, 0, sizeof(buffer));
    strcat(buffer, "\n Доступные пользователи \n");
    strcat(buffer, "0. Вернуться в главное меню\n");

    int available = 0;
    for (int i = 0; i < clients_counter; i++) {
        if (clients[i].authorized && clients[i].socket != 0 &&
            strcmp(clients[i].login, current_user) != 0) {

            char status[50];
            if (clients[i].in_chat) {
                if (strcmp(clients[i].chat_partner, current_user) == 0) {
                    sprintf(status, "(сейчас в чате с вами)");
                }
                else {
                    sprintf(status, "(занят, в чате с %s)", clients[i].chat_partner);
                }
            }
            else {
                sprintf(status, "(свободен)");
            }

            char user_info[200];
            sprintf(user_info, "%d. %s %s\n", available + 1, clients[i].login, status);
            strcat(buffer, user_info);
            available++;
        }
    }

    if (available == 0) {
        strcat(buffer, "Нет доступных пользователей\n");
    }

    strcat(buffer, "===================================\n");
    strcat(buffer, "Выберите номер собеседника: ");

    send(client_sock, buffer, strlen(buffer) + 1, 0);
}
void show_main_menu(SOCKET client_sock) {
    char menu[] = "\n=== ГЛАВНОЕ МЕНЮ ===\n"
        "1. Отправить сообщение\n"
        "2. Открыть чат с пользователем\n"
        "3. Показать активных пользователей\n"
        "4. Выход\n"
        "Выберите действие: ";
    send(client_sock, menu, sizeof(menu), 0);
}
//Добавить непрочитанное
void add_pending_message(const char* sender, const char* message) {
    EnterCriticalSection(&pending_cs);
    PendingMsg* new_msg = (PendingMsg*)malloc(sizeof(PendingMsg));
    if (!new_msg) {
        LeaveCriticalSection(&pending_cs);
        return;
    }
    strcpy(new_msg->sender, sender);
    strcpy(new_msg->message, message);
    new_msg->next = pending_list;
    pending_list = new_msg;
    LeaveCriticalSection(&pending_cs);
}
//получить непрочитанные
void get_pending_for_sender(const char* sender, char*** out_messages, int* out_count) {
    EnterCriticalSection(&pending_cs);
    int count = 0;
    PendingMsg* cur = pending_list;
    while (cur) {
        if (strcmp(cur->sender, sender) == 0) count++;
        cur = cur->next;
    }
    if (count == 0) {
        *out_messages = NULL;
        *out_count = 0;
        LeaveCriticalSection(&pending_cs);
        return;
    }
    char** msgs = (char**)malloc(count * sizeof(char*));
    if (!msgs) {
        *out_messages = NULL;
        *out_count = 0;
        LeaveCriticalSection(&pending_cs);
        return;
    }
    int idx = 0;
    PendingMsg* prev = NULL;
    cur = pending_list;
    while (cur) {
        if (strcmp(cur->sender, sender) == 0) {
            msgs[idx] = _strdup(cur->message);
            idx++;
            if (prev) prev->next = cur->next;
            else pending_list = cur->next;
            PendingMsg* to_free = cur;
            cur = cur->next;
            free(to_free);
        }
        else {
            prev = cur;
            cur = cur->next;
        }
    }
    *out_messages = msgs;
    *out_count = idx;
    LeaveCriticalSection(&pending_cs);
}

void cleanup_client(Client* clients, int client_id, int clients_count) {
    char partner_login[MAX_LOGIN];
    strcpy(partner_login, clients[client_id].chat_partner);

    // Если клиент был в чате, уведомить собеседника
    if (clients[client_id].in_chat && strlen(partner_login) > 0) {
        for (int i = 0; i < clients_count; i++) {
            if (strcmp(clients[i].login, partner_login) == 0) {
                // сброс флагов чата у собеседника
                clients[i].in_chat = 0;
                memset(clients[i].chat_partner, 0, MAX_LOGIN);

                if (clients[i].socket != 0) {
                    char notify_msg[] = "\n=== Собеседник отключился. Вы возвращены в главное меню ===\n";
                    send(clients[i].socket, notify_msg, strlen(notify_msg) + 1, 0);
                    show_main_menu(clients[i].socket);
                }
                break;
            }
        }
    }

    clients[client_id].authorized = 0;
    clients[client_id].socket = 0;
    clients[client_id].in_chat = 0;
    memset(clients[client_id].chat_partner, 0, MAX_LOGIN);
}


void handle_received_message(const char* buf, SOCKET sock) {  
    fflush(stdout);
    // Команда начала чата
    if (strstr(buf, "=== Чат с ") != NULL && !in_chat) {
        const char* p = strstr(buf, "=== Чат с ");
        sscanf(p + 10, "%[^ ]", pending_partner);
        need_enter_chat = 1;
        
        return;
    }

    //  Проверка, является ли сообщение пользовательским (формат "login: message")
    int is_user_msg = 0;
    char sender[MAX_LOGIN];
    if (strchr(buf, ':') != NULL) {
        sscanf(buf, "%[^:]:", sender);
        // Фильтрация системных строк с двоеточием
        if (strlen(sender) > 0 && sender[0] != ' ' && sender[0] != '\t' &&
            strcmp(sender, "Выберите действие") != 0 &&
            strcmp(sender, "Выберите номер собеседника") != 0 &&
            strcmp(sender, "Доступные пользователи") != 0 &&
            strcmp(sender, "=== ГЛАВНОЕ МЕНЮ ===") != 0 &&
            strchr(sender, ' ') == NULL) {
            is_user_msg = 1;
        }
    }

    // Обработка пользовательского сообщения
    if (is_user_msg) {
        if (in_chat && strcmp(sender, current_partner) == 0) {
            time_t now = time(NULL);
            struct tm* t = localtime(&now);
            char time_str[25];
            snprintf(time_str, sizeof(time_str), "[%02d-%02d-%04d %02d:%02d]",
                t->tm_mday, t->tm_mon + 1, t->tm_year + 1900,
                t->tm_hour, t->tm_min);
            char line[BUFFER_SIZE];
            snprintf(line, sizeof(line), "%s %s", time_str, buf);  // buf = "логин: текст"
            add_to_history(line);
            draw_chat_window();
            return;
        }
        else {
            add_pending_message(sender, buf);
            printf("\n[!] Новое сообщение от %s (введите '/chat %s' чтобы ответить)\n", sender, sender);
            if (!in_chat) printf("> ");
            fflush(stdout);
            return;
        }
    }

    // История
    if (buf[0] == '[') {
        
        if (in_chat) {
            add_to_history(buf);
            draw_chat_window();
        }
        else {
            char** new_buf = (char**)realloc(pending_history, (pending_history_count + 1) * sizeof(char*));
            if (new_buf) {
                pending_history = new_buf;
                pending_history[pending_history_count] = _strdup(buf);
                pending_history_count++;
            }
        }
        return;
    }

    // Все остальные сообщения (меню, списки, уведомления)
    if (!in_chat) {
        if (strlen(buf) > 0 && buf[0] != '\n') {
            printf("%s\n", buf);
            fflush(stdout);
        }
    }
}

//функция для обработки сообщений клиента (каждый клиент в своём потоке)
DWORD WINAPI client_handler(LPVOID lpParam) {
    ThreadData* data = (ThreadData*)lpParam;
    SOCKET sock = data->client_sock;
    int id = data->client_id;
    Client* clients = data->clients;
    int* count = data->client_count;

    char buffer[BUFFER_SIZE];

    while (1) {
        memset(buffer, 0, BUFFER_SIZE);
        int ret = recv(sock, buffer, BUFFER_SIZE, 0);
        if (ret <= 0) break;

        Client* me = &clients[id];

        // CHAT:login 
        if (strncmp(buffer, "CHAT:", 5) == 0) {
            char target_login[MAX_LOGIN];
            strcpy(target_login, buffer + 5);
            Client* partner = NULL;
            for (int i = 0; i < *count; i++) {
                if (clients[i].authorized && strcmp(clients[i].login, target_login) == 0) {
                    partner = &clients[i];
                    break;
                }
            }
            if (!partner) {
                send(sock, "Пользователь не найден.\n", 24, 0);
                show_main_menu(sock);
                continue;
            }
            if (me->in_chat) {
                send(sock, "Вы уже в чате.\n", 16, 0);
                show_main_menu(sock);
                continue;
            }
            // отказ, если партнёр в чате не с нами
            if (partner->in_chat && strcmp(partner->chat_partner, me->login) != 0) {
                send(sock, "Пользователь сейчас занят другим чатом.\n", 36, 0);
                show_main_menu(sock);
                continue;
            }

            // Включаем чат у инициатора
            me->in_chat = 1;
            strcpy(me->chat_partner, target_login);

            // Включение партнёра
            if (!partner->in_chat) {
                partner->in_chat = 1;
                strcpy(partner->chat_partner, me->login);
                char start[BUFFER_SIZE];
                snprintf(start, sizeof(start), "=== Чат с %s начат ===", me->login);
                send(partner->socket, start, strlen(start) + 1, 0);
                send_chat_history(partner->socket, partner->user_id, me->user_id);
            }
            else {
                // Партнёр уже ждал нас в чате — просто уведомим
                char join_msg[100];
                snprintf(join_msg, sizeof(join_msg),
                    "Собеседник %s присоединился к чату.\n", me->login);
                send(partner->socket, join_msg, strlen(join_msg) + 1, 0);
            }

            char start[BUFFER_SIZE];
            snprintf(start, sizeof(start), "=== Чат с %s начат ===", target_login);
            send(sock, start, strlen(start) + 1, 0);
            send_chat_history(sock, me->user_id, partner->user_id);
            continue;
        }

        // РЕЖИМ ЧАТА 
        if (me->in_chat) {
            if (strcmp(buffer, "stop") == 0) {
                int partner_id = get_user_id_by_login(me->chat_partner);
                if (partner_id != -1) {
                    for (int i = 0; i < *count; i++) {
                        if (clients[i].user_id == partner_id &&
                            clients[i].in_chat &&
                            strcmp(clients[i].chat_partner, me->login) == 0) {
                            send(clients[i].socket, "\n=== Собеседник покинул чат ===\n", 33, 0);
                            clients[i].in_chat = 0;
                            memset(clients[i].chat_partner, 0, MAX_LOGIN);
                            show_main_menu(clients[i].socket);
                            break;
                        }
                    }
                }
                me->in_chat = 0;
                memset(me->chat_partner, 0, MAX_LOGIN);
                show_main_menu(sock);
                continue;
            }

            if (strlen(buffer) == 0) continue;
            censor_message(buffer);
            int partner_id = get_user_id_by_login(me->chat_partner);
            if (partner_id != -1) {
                save_message(me->user_id, partner_id, buffer);

                for (int i = 0; i < *count; i++) {
                    if (clients[i].user_id == partner_id) {
                        // отправляем в формате "логин: сообщение"
                        char formatted[BUFFER_SIZE];
                        snprintf(formatted, sizeof(formatted), "%s: %s", me->login, buffer);
                        send(clients[i].socket, formatted, strlen(formatted) + 1, 0);
                        break;
                    }
                }
            }
            continue;
        }

        //  РЕЖИМ МЕНЮ 
        if (strlen(buffer) == 1 && buffer[0] >= '1' && buffer[0] <= '4') {
            int choice = buffer[0] - '0';

            if (choice == 1) {  // Отправить сообщение
                send_clients_list(sock, clients, *count, me->login);
                memset(buffer, 0, BUFFER_SIZE);
                recv(sock, buffer, BUFFER_SIZE, 0);
                int user_choice = atoi(buffer);
                if (user_choice == 0) {
                    show_main_menu(sock);
                    continue;
                }

                int selected = 0;
                Client* receiver = NULL;
                for (int i = 0; i < *count; i++) {
                    if (clients[i].authorized && strcmp(clients[i].login, me->login) != 0) {
                        selected++;
                        if (selected == user_choice) {
                            receiver = &clients[i];
                            break;
                        }
                    }
                }
                if (!receiver) {
                    send(sock, "Неверный номер пользователя.\n", 27, 0);
                    show_main_menu(sock);
                    continue;
                }

                send(sock, "Введите сообщение: ", 20, 0);
                memset(buffer, 0, BUFFER_SIZE);
                int ret2 = recv(sock, buffer, BUFFER_SIZE, 0);
                if (ret2 <= 0 || strlen(buffer) == 0) {
                    show_main_menu(sock);
                    continue;
                }

                censor_message(buffer);
                save_message(me->user_id, receiver->user_id, buffer);

                char notify[BUFFER_SIZE];
                snprintf(notify, sizeof(notify), "%s: %s", me->login, buffer);
                send(receiver->socket, notify, strlen(notify) + 1, 0);

                send(sock, "Сообщение отправлено.\n", 22, 0);
                show_main_menu(sock);
                continue;
            }
            else if (choice == 2) {  // Открыть чат с пользователем
                send_clients_list(sock, clients, *count, me->login);
                memset(buffer, 0, BUFFER_SIZE);
                recv(sock, buffer, BUFFER_SIZE, 0);
                int user_choice = atoi(buffer);
                if (user_choice == 0) {
                    show_main_menu(sock);
                    continue;
                }

                int selected = 0;
                Client* partner = NULL;
                for (int i = 0; i < *count; i++) {
                    if (clients[i].authorized && strcmp(clients[i].login, me->login) != 0) {
                        selected++;
                        if (selected == user_choice) {
                            partner = &clients[i];
                            break;
                        }
                    }
                }
                if (!partner) {
                    send(sock, "Неверный номер пользователя.\n", 27, 0);
                    show_main_menu(sock);
                    continue;
                }
                if (me->in_chat) {
                    send(sock, "Вы уже в чате.\n", 16, 0);
                    show_main_menu(sock);
                    continue;
                }
                
                if (partner->in_chat && strcmp(partner->chat_partner, me->login) != 0) {
                    send(sock, "Пользователь сейчас занят другим чатом.\n", 36, 0);
                    show_main_menu(sock);
                    continue;
                }

                // Включаем чат у инициатора
                me->in_chat = 1;
                strcpy(me->chat_partner, partner->login);

                // включаем партнёра
                if (!partner->in_chat) {
                    partner->in_chat = 1;
                    strcpy(partner->chat_partner, me->login);
                    char start[BUFFER_SIZE];
                    snprintf(start, sizeof(start), "=== Чат с %s начат ===", me->login);
                    send(partner->socket, start, strlen(start) + 1, 0);
                    send_chat_history(partner->socket, partner->user_id, me->user_id);
                }
                else {
                    
                    char join_msg[100];
                    snprintf(join_msg, sizeof(join_msg),
                        "Собеседник %s присоединился к чату.\n", me->login);
                    send(partner->socket, join_msg, strlen(join_msg) + 1, 0);
                }

                char start[BUFFER_SIZE];
                snprintf(start, sizeof(start), "=== Чат с %s начат ===", partner->login);
                send(sock, start, strlen(start) + 1, 0);
                send_chat_history(sock, me->user_id, partner->user_id);
                continue;
            }
            else if (choice == 3) {  // Показать активных пользователей
                send_clients_list(sock, clients, *count, me->login);
                show_main_menu(sock);
            }
            else if (choice == 4) {  // Выход
                send(sock, "До свидания!\n", 14, 0);
                break;
            }
        }
        else {
            send(sock, "Неверная команда.\n", 19, 0);
            show_main_menu(sock);
        }
    }

    //  Отключение клиента 
    printf("Клиент %s (ID: %d) отключился\n", clients[id].login, id);

    if (clients[id].in_chat && strlen(clients[id].chat_partner) > 0) {
        char partner_login[MAX_LOGIN];
        strcpy(partner_login, clients[id].chat_partner);
        for (int i = 0; i < *count; i++) {
            if (strcmp(clients[i].login, partner_login) == 0) {
                send(clients[i].socket, "\n=== Собеседник отключился ===\n", 31, 0);
                clients[i].in_chat = 0;
                memset(clients[i].chat_partner, 0, MAX_LOGIN);
                show_main_menu(clients[i].socket);
                break;
            }
        }
    }

    clients[id].authorized = 0;
    clients[id].socket = 0;
    clients[id].in_chat = 0;
    memset(clients[id].login, 0, MAX_LOGIN);
    memset(clients[id].chat_partner, 0, MAX_LOGIN);
    clients[id].user_id = -1;

    closesocket(sock);
    free(data);
    return 0;
}

//получение потоков
DWORD WINAPI receive_thread_func(LPVOID param) {
    SOCKET sock = *(SOCKET*)param;
    char buf[BUFFER_SIZE];
    char line[BUFFER_SIZE];
    while (1) {
        memset(buf, 0, BUFFER_SIZE);
        int ret = recv(sock, buf, BUFFER_SIZE, 0);
        if (ret <= 0) break;

        char* next = buf;
        char* newline;
        while ((newline = strchr(next, '\n')) != NULL) {
            int len = newline - next;
            if (len >= BUFFER_SIZE) len = BUFFER_SIZE - 1;
            memcpy(line, next, len);
            line[len] = '\0';
            handle_received_message(line, sock);
            next = newline + 1;
        }
        if (*next != '\0') {
            strcpy(line, next);
            handle_received_message(line, sock);
        }
    }
    return 0;
}

// функция для выполнения аутентификации(логин и пароль)
int do_login(SOCKET sock) {
    char buf[BUFFER_SIZE];
    char login[MAX_LOGIN];
    char password[MAX_PASSWORD];

    // Получаем запрос логина
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);
    fgets(login, MAX_LOGIN, stdin);
    login[strcspn(login, "\n")] = 0;
    send(sock, login, strlen(login) + 1, 0);

    // Получаем запрос пароля
    recv(sock, buf, BUFFER_SIZE, 0);
    masked_input(password, MAX_PASSWORD, buf);
    send(sock, password, strlen(password) + 1, 0);

    // Получаем результат
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);
    return (strstr(buf, "успешно") != NULL);
}


// Запуск сервера 
void run_server() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    SOCKADDR_IN addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(listen_sock, (struct sockaddr*)&addr, sizeof(addr));
    listen(listen_sock, SOMAXCONN);
    printf("Сервер запущен на порту %d\n", PORT);

    if (!init_database()) return;
    init_login_attempts();
    init_censored_words();
    Client clients[MAX_CLIENTS];
    int clients_count = 0;

    while (1) {
        SOCKET client_sock = accept(listen_sock, NULL, NULL);
        printf("Новый клиент\n");

        const char* menu = "=== Добро пожаловать! ===\n1. Войти\n2. Зарегистрироваться\nВыберите действие: ";
        send(client_sock, menu, strlen(menu) + 1, 0);

        char buffer[BUFFER_SIZE] = { 0 };
        int recv_ret = recv(client_sock, buffer, BUFFER_SIZE, 0);
        if (recv_ret <= 0) {
            closesocket(client_sock);
            continue;
        }
        int choice = atoi(buffer);

        Client new_client;
        memset(&new_client, 0, sizeof(Client));
        int auth_ok = 0;

        //  ВХОД 
        if (choice == 1) {
            char login[MAX_LOGIN], pass[MAX_PASSWORD];
            int attempts = 0;

            while (attempts < MAX_LOGIN_ATTEMPTS) {
                send(client_sock, "Логин: ", 8, 0);
                if (recv(client_sock, buffer, BUFFER_SIZE, 0) <= 0) {
                    closesocket(client_sock);
                    attempts = MAX_LOGIN_ATTEMPTS;  // выходим из цикла
                    break;
                }
                strcpy(login, buffer);

                if (is_blocked(login)) {
                    send(client_sock, "Вход заблокирован на 30 секунд из-за превышения попыток.\n", 58, 0);
                    closesocket(client_sock);
                    attempts = MAX_LOGIN_ATTEMPTS;
                    break;
                }

                send(client_sock, "Пароль: ", 9, 0);
                if (recv(client_sock, buffer, BUFFER_SIZE, 0) <= 0) {
                    closesocket(client_sock);
                    attempts = MAX_LOGIN_ATTEMPTS;
                    break;
                }
                strcpy(pass, buffer);

                int uid;
                if (authenticate_user(login, pass, &uid)) {
                    send(client_sock, "OK\n", 4, 0);
                    strcpy(new_client.login, login);
                    new_client.user_id = uid;
                    new_client.authorized = 1;
                    auth_ok = 1;
                    reset_attempt(login);
                    show_main_menu(client_sock);
                    break;   // успешный вход
                }
                else {
                    record_failed_attempt(login);
                    attempts++;
                    if (attempts < MAX_LOGIN_ATTEMPTS) {
                        char msg[100];
                        snprintf(msg, sizeof(msg),
                            "Неверный логин или пароль. Осталось попыток: %d\n",
                            MAX_LOGIN_ATTEMPTS - attempts);
                        send(client_sock, msg, strlen(msg) + 1, 0);
                    }
                    else {
                        send(client_sock,
                            "Превышено количество попыток. Вход заблокирован на 30 секунд.\n", 61, 0);
                        closesocket(client_sock);
                    }
                }
            }
        }
        // РЕГИСТРАЦИЯ 
        else if (choice == 2) {
            send(client_sock, "Логин: ", 8, 0);
            if (recv(client_sock, buffer, BUFFER_SIZE, 0) <= 0) {
                closesocket(client_sock);
                continue;
            }
            char login[MAX_LOGIN], pass[MAX_PASSWORD], confirm[MAX_PASSWORD];
            strcpy(login, buffer);

            if (get_user_id_by_login(login) != -1) {
                send(client_sock, "Логин занят\n", 13, 0);
                closesocket(client_sock);
                continue;
            }

            send(client_sock, "Пароль: ", 9, 0);
            if (recv(client_sock, buffer, BUFFER_SIZE, 0) <= 0) {
                closesocket(client_sock);
                continue;
            }
            strcpy(pass, buffer);

            send(client_sock, "Подтвердите пароль: ", 21, 0);
            if (recv(client_sock, buffer, BUFFER_SIZE, 0) <= 0) {
                closesocket(client_sock);
                continue;
            }
            strcpy(confirm, buffer);

            if (strcmp(pass, confirm) != 0) {
                send(client_sock, "Пароли не совпадают\n", 21, 0);
                closesocket(client_sock);
                continue;
            }

            if (register_user(login, pass)) {
                send(client_sock, "Регистрация успешна\n", 21, 0);
                int uid;
                if (authenticate_user(login, pass, &uid)) {
                    send(client_sock, "OK\n", 4, 0);
                    strcpy(new_client.login, login);
                    new_client.user_id = uid;
                    new_client.authorized = 1;
                    auth_ok = 1;
                    show_main_menu(client_sock);
                }
                else {
                    send(client_sock, "Ошибка авторизации после регистрации\n", 38, 0);
                }
            }
            else {
                send(client_sock, "Ошибка БД\n", 11, 0);
                closesocket(client_sock);
                continue;
            }
        }
        else {
            send(client_sock, "Неверный выбор\n", 16, 0);
            closesocket(client_sock);
            continue;
        }

        // Если аутентификация не удалась, закрываем сокет и принимаем следующего
        if (!auth_ok) {
            closesocket(client_sock);
            continue;
        }

        // Добавляем клиента в массив и запускаем поток
        new_client.socket = client_sock;
        new_client.client_id = clients_count;
        clients[clients_count] = new_client;

        ThreadData* data = (ThreadData*)malloc(sizeof(ThreadData));
        if (!data) {
            closesocket(client_sock);
            continue;
        }
        data->client_sock = client_sock;
        data->client_id = clients_count;
        data->clients = clients;
        data->client_count = &clients_count;
        CreateThread(NULL, 0, client_handler, (LPVOID)data, 0, NULL);

        clients_count++;
    }
    PQfinish(db_conn);
    WSACleanup();
}

void run_client() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    SOCKADDR_IN addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("Ошибка подключения\n");
        closesocket(sock);
        WSACleanup();
        return;
    }
    printf("Подключено к серверу\n");

    char buf[BUFFER_SIZE];
    // Меню входа/регистрации
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);
    fgets(buf, BUFFER_SIZE, stdin);
    send(sock, buf, strlen(buf) + 1, 0);
    int choice = atoi(buf);
    int auth_ok = 0;

    if (choice == 1) {
        auth_ok = perform_login(sock);
    }
    else if (choice == 2) {
        if (client_register(sock)) auth_ok = 1;
    }
    else {
        printf("Неверный выбор\n");
        closesocket(sock);
        WSACleanup();
        return;
    }

    if (!auth_ok) {
        printf("Вход не выполнен\n");
        closesocket(sock);
        WSACleanup();
        return;
    }

    printf("Вы успешно вошли!\n");

    InitializeCriticalSection(&cs);
    InitializeCriticalSection(&pending_cs);
    HANDLE recv_thread = CreateThread(NULL, 0, receive_thread_func, &sock, 0, NULL);

    // Главное меню 
    recv(sock, buf, BUFFER_SIZE, 0);
    printf("%s", buf);

    while (1) {
        if (need_enter_chat) {
            need_enter_chat = 0;
            strcpy(current_partner, pending_partner);
            in_chat = 1;
            free_history();

            // Добавляем строки истории, накопленные до входа формата [timestamp] ...
            for (int i = 0; i < pending_history_count; i++) {
                add_to_history(pending_history[i]);
                free(pending_history[i]);
            }
            free(pending_history);
            pending_history = NULL;
            pending_history_count = 0;

            // Удаление старых уведомлений от этого собеседника, чтобы не дублировались
            char** dummy_msgs = NULL;
            int dummy_count = 0;
            get_pending_for_sender(current_partner, &dummy_msgs, &dummy_count);
            for (int i = 0; i < dummy_count; i++) free(dummy_msgs[i]);
            free(dummy_msgs);

            draw_chat_window();
            continue;
        }

        if (in_chat) {
            fgets(buf, BUFFER_SIZE, stdin);
            buf[strcspn(buf, "\n")] = 0;
            if (strcmp(buf, "stop") == 0) {
                send(sock, "stop", 5, 0);
                in_chat = 0;
                free_history();
                memset(current_partner, 0, MAX_LOGIN);
                system("cls");
                printf("=== Чат завершён. Возврат в главное меню ===\n");
            }
            else if (strlen(buf) > 0) {
                send(sock, buf, (int)strlen(buf) + 1, 0);
                time_t now = time(NULL);
                struct tm* t = localtime(&now);
                char self_msg[BUFFER_SIZE];
                snprintf(self_msg, sizeof(self_msg), "[%02d-%02d-%04d %02d:%02d] Вы: %s",
                    t->tm_mday, t->tm_mon + 1, t->tm_year + 1900,
                    t->tm_hour, t->tm_min, buf);
                add_to_history(self_msg);
                draw_chat_window();
            }
        }
        else {
            printf("> ");
            fflush(stdout);
            fgets(buf, BUFFER_SIZE, stdin);
            buf[strcspn(buf, "\n")] = 0;
            if (strlen(buf) == 0) continue;

            // Локальные команды
            if (buf[0] == '/') {
                if (strcmp(buf, "/help") == 0) {
                    printf("Доступные команды:\n");
                    printf("  /list      - показать активных пользователей\n");
                    printf("  /pending   - показать непрочитанные сообщения\n");
                    printf("  /chat имя  - открыть чат с пользователем\n");
                    printf("  /help      - справка\n");
                    continue;
                }
                else if (strcmp(buf, "/list") == 0) {
                    send(sock, "3", 2, 0);  
                    continue;
                }
                else if (strcmp(buf, "/pending") == 0) {
                    EnterCriticalSection(&pending_cs);
                    if (!pending_list) {
                        printf("Нет непрочитанных сообщений.\n");
                    }
                    else {
                        printf("Непрочитанные сообщения:\n");
                        PendingMsg* cur = pending_list;
                        while (cur) {
                            printf("- от %s: %s\n", cur->sender, cur->message);
                            cur = cur->next;
                        }
                    }
                    LeaveCriticalSection(&pending_cs);
                    continue;
                }
                else if (strncmp(buf, "/chat ", 6) == 0) {
                    char target[MAX_LOGIN];
                    strcpy(target, buf + 6);
                    char cmd[BUFFER_SIZE];
                    snprintf(cmd, sizeof(cmd), "CHAT:%s", target);
                    send(sock, cmd, strlen(cmd) + 1, 0);
                    continue;
                }
                else {
                    printf("Неизвестная команда. Введите /help.\n");
                    continue;
                }
            }
            else {
                // Обычная команда (цифра 1-4)
                send(sock, buf, (int)strlen(buf) + 1, 0);
            }
        }
    }

    CloseHandle(recv_thread);
    DeleteCriticalSection(&pending_cs);
    DeleteCriticalSection(&cs);
    closesocket(sock);
    WSACleanup();
}
int main()
{
    SetConsoleCP(1251);
    SetConsoleOutputCP(1251);
    system("color f0");

    char choice;
    printf("=== Добро пожаловать в чаттер! ===\n");
    printf("s-запустить сервер\n");
    printf("k-запустить клиент\n");
    do {
        scanf("%c", &choice);
        getchar();
        if (choice == 's')
            run_server();
        else if (choice == 'k')
            run_client();
        else
            printf("Неверный выбор");
    } while (choice != 'k' && choice != 's');
    return 0;

}

