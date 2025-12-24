#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <time.h>
#include <string.h>

#define LOG_FILE "os_security_log.txt"

/* ---------- GLOBAL FLAGS ---------- */
int initialized = 0;

/* ---------- TIMESTAMP ---------- */
void get_time(char *buf) {
    time_t now;
    time(&now);
    strftime(buf, 32, "%Y-%m-%d %H:%M:%S", localtime(&now));
}

/* ---------- LOGGER (CONSOLE + FILE) ---------- */
void log_event(const char *level, const char *msg) {
    FILE *fp;
    char timebuf[32];
    get_time(timebuf);

    printf("[%s] [%s] %s\n", timebuf, level, msg);

    fp = fopen(LOG_FILE, "a");
    if (!fp) return;
    fprintf(fp, "[%s] [%s] %s\n", timebuf, level, msg);
    fclose(fp);
}

/* ---------- PROCESS MONITOR ---------- */
void monitor_processes() {
    static DWORD oldPids[2048];
    static int oldCount = 0;

    DWORD newPids[2048];
    int newCount = 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);

    if (Process32First(snap, &pe)) {
        do {
            newPids[newCount++] = pe.th32ProcessID;

            int found = 0;
            for (int i = 0; i < oldCount; i++) {
                if (oldPids[i] == pe.th32ProcessID) {
                    found = 1;
                    break;
                }
            }

            if (!found && initialized) {
                char msg[256];
                sprintf(msg, "Process STARTED: %s (PID %lu)",
                        pe.szExeFile, pe.th32ProcessID);
                log_event("INFO", msg);

                if (strstr(pe.szExeFile, "cmd") ||
                    strstr(pe.szExeFile, "powershell") ||
                    strstr(pe.szExeFile, "taskmgr")) {
                    log_event("ALERT",
                              "High-risk system process detected");
                }
            }

        } while (Process32Next(snap, &pe));
    }

    for (int i = 0; i < oldCount; i++) {
        int found = 0;
        for (int j = 0; j < newCount; j++) {
            if (oldPids[i] == newPids[j]) {
                found = 1;
                break;
            }
        }
        if (!found && initialized) {
            char msg[128];
            sprintf(msg, "Process TERMINATED (PID %lu)", oldPids[i]);
            log_event("INFO", msg);
        }
    }

    memcpy(oldPids, newPids, sizeof(DWORD) * newCount);
    oldCount = newCount;
    initialized = 1;

    CloseHandle(snap);
}

/* ---------- FILE MONITOR ---------- */
DWORD WINAPI monitor_files(LPVOID param) {
    HANDLE dir = CreateFile(
        "C:\\SecurityMonitor",
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL);

    char buffer[1024];
    DWORD bytes;

    while (ReadDirectoryChangesW(
        dir,
        buffer,
        sizeof(buffer),
        TRUE,
        FILE_NOTIFY_CHANGE_FILE_NAME |
        FILE_NOTIFY_CHANGE_LAST_WRITE,
        &bytes,
        NULL,
        NULL)) {

        log_event("ALERT",
                  "CRITICAL FILE SYSTEM CHANGE detected");
    }

    return 0;
}

/* ---------- MAIN ---------- */
int main() {
    CreateDirectory("C:\\SecurityMonitor", NULL);

    printf("===========================================\n");
    printf(" REAL-TIME OS SECURITY EVENT LOGGER (C)\n");
    printf("===========================================\n");
    printf("Monitoring started... Press CTRL + C to stop\n\n");

    log_event("INFO", "Security Logger Started");

    CreateThread(NULL, 0, monitor_files, NULL, 0, NULL);

    while (1) {
        monitor_processes();
        Sleep(2000);
    }

    return 0;
}
