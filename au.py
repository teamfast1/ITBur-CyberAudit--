import os
import stat
import subprocess
import json

class SecurityAuditor:
    def __init__(self):
        self.report = []

    def add_finding(self, category, threat, recommendation):
        self.report.append({
            "Категория": category,
            "Угроза": threat,
            "Рекомендация по устранению": recommendation
        })

    def audit_file_permissions(self):
        print("[*] Запуск аудита файловой системы...")
        directories_to_check = ['/etc', '/var', '/home']
        
        for directory in directories_to_check:
            if not os.path.exists(directory):
                continue
            
            for root, dirs, files in os.walk(directory):
                for name in files:
                    filepath = os.path.join(root, name)
                    try:
                        file_stat = os.stat(filepath)
                        mode = file_stat.st_mode
                        if bool(mode & stat.S_IWOTH) and bool(mode & stat.S_IROTH) and bool(mode & stat.S_IXOTH):
                            self.add_finding(
                                "Анализ прав доступа",
                                f"Файл с критически опасными правами (777): {filepath}",
                                f"sudo chmod 644 {filepath} (или 755 для исполняемых файлов)"
                            )
                        
                        if "shadow" in name and bool(mode & stat.S_IROTH):
                             self.add_finding(
                                "Утечка данных",
                                f"Файл с хешами паролей доступен для чтения: {filepath}",
                                f"sudo chmod 640 {filepath} && sudo chown root:shadow {filepath}"
                            )
                    except PermissionError:
                        pass
                    except FileNotFoundError:
                        pass

    def audit_network(self):
        print("[*] Запуск сетевого аудита...")
        try:
            result = subprocess.run(['ss', '-tulpn'], capture_output=True, text=True)
            output = result.stdout
            
            dangerous_ports = {"21": "FTP (передает данные в открытом виде)", 
                               "23": "Telnet (устаревший и небезопасный протокол)"}
            
            for line in output.split('\n'):
                for port, desc in dangerous_ports.items():
                    if f":{port} " in line:
                        self.add_finding(
                            "Сетевой аудит",
                            f"Обнаружен открытый порт {port} ({desc})",
                            f"sudo ufw deny {port} && sudo systemctl stop <имя_сервиса>"
                        )
        except Exception as e:
            print(f"[-] Ошибка при проверке сети: {e}")

    def generate_report(self):
        print("\n" + "="*50)
        print(" ОТЧЕТ АВТОМАТИЧЕСКОГО АУДИТОРА БЕЗОПАСНОСТИ")
        print("="*50)
        
        if not self.report:
            print("[+] Уязвимостей не найдено. Система в безопасности.")
            return

        print(json.dumps(self.report, indent=4, ensure_ascii=False))
        
        print("="*50)
        print(f"Всего найдено проблем: {len(self.report)}")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[!] Внимание: Для полного сканирования рекомендуется запускать скрипт с правами root (sudo).")
        
    auditor = SecurityAuditor()
    auditor.audit_file_permissions()
    auditor.audit_network()
    auditor.generate_report()