# Главный файл

import json
from pathlib import Path

import csv
from datetime import datetime

import matplotlib.pyplot as plt

import os
import requests
from dotenv import load_dotenv

load_dotenv()

#Получение данных об уязвимостях из Vulners
def get_vulners_data():
    api_key = os.getenv("VULNERS_API_KEY")

    if not api_key:
        print("API-ключ Vulners не найден")
        return

    url = "https://vulners.com/api/v3/search/lucene/"

    headers = {
        "X_Api-Key": api_key,
        "Content_Type": "application/json"
    }

    payload = {
        "query": "type:cve",
        "skip": 0,
        "size": 5,
        "fields": ["id", "title", "published", "cvss"]
    }

    try:
        response = requests.post(
            url,
            headers = headers,
            json = payload,
            timeout = 15
        )

        print("HTTP статус:", response.status_code)
        print("Тип ответа:", response.headers.get("Content-Type"))

        if response.status_code == 403:
            print("Vulners или Cloudflare отклонил запрос.")
            print("Похоже, получена страница проверки Cloudflare, а не ответ API.")
            return

        response.raise_for_status()
        vulners_data = response.json()

        if vulners_data.get("result") != "OK":
            print("Vulners вернул ошибку:", vulners_data)
            return

        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok = True)

        with open(reports_dir / "vulners_report.json", "w", encoding = "utf-8") as f:
            json.dump(vulners_data, f, ensure_ascii = False, indent = 4)

        print("Данные Vulners успешно получены!")
        print("Отчет сохранен в reports/vulners_report.json")

    except requests.exceptions.HTTPError as error:
        print("Ошибка HTTP:", error)

        if error.response is not None:
            print("Ответ Vulners:", error.response.text[:1000])

    except requests.exceptions.RequestException as error:
        print("Ошибка подключения к Vulners:", error)

    except ValueError:
        print("Не удалось обработать ответ Vulners")

#Путь к журналу событий
log_file = Path("data") / "suricata.log"

#Счетчик событий
dns_count = 0
alert_count = 0

#Словарь для подсчета DNS-запросов
domain_count = {}

#Список IP-адресов, по котором были обнаружены предупреждения и уровень серьезности IP-адреса
suspicious_ips = {}
ip_severity = {}

#Существует ли файл?
if not log_file.exists():
    print("Файл журнала событий не обнаружен")
else:
    #Открываем и читаем файл
    with open(log_file, "r", encoding = "utf-8") as f:
        print("=" * 60)
        for line in f:

            event = json.loads(line)
            event_type = event['event_type']
            src_ip = event['src_ip']

            if event_type == "dns":
                dns_count += 1
                domain = event["dns"]["rrname"]
                domain_count[domain] = domain_count.get(domain, 0) + 1
                print(f"DNS-запрос: {domain}")
                print(f"IP-адрес источника: {src_ip}")

            elif event_type == "alert":
                alert_count += 1
                signature = event["alert"]["signature"]
                severity = event["alert"]["severity"]
                ip_severity[src_ip] = severity
                suspicious_ips[src_ip] = suspicious_ips.get(src_ip, 0) + 1

                print(f"!!! ОБНАРУЖЕНО ПРЕДУПРЕЖДЕНИЕ: {signature}")
                print(f"IP-адрес источника: {src_ip}")
                print(f"Уровень серьезности: {severity}")
            
            
            print("-" * 60)

        #Расчет для каждого подозрительного IP
        risk_scores = {}
        report_data = []

        for ip, count in suspicious_ips.items():
            severity = ip_severity[ip]
            severity_score = (4 - severity) * 20
            frequency_score = min(count * 10, 30)
            risk_value = min(severity_score + frequency_score, 100)

            if risk_value < 25:
                risk_level = "Низкий"
            elif risk_value < 50:
                risk_level = "Средний"
            elif risk_value < 75:
                risk_level = "Высокий"
            else:
                risk_level = "Критический"

            risk_scores[ip] = {
                "score": risk_value,
                "level": risk_level
            }
            if risk_level =="Критический":
                action = "БЛОКИРОВКА IP (имитация)"
            elif risk_level == "Высокий":
                action = "БЛОКИРОВКА IP (имитация)"
            elif risk_level =="Средний":
                action = "Отправка предупреждения"
            else:
                action = "Наблюдение"

            risk_scores[ip]["action"] = action
            report_data.append({
                "ip": ip,
                "alerts_count": severity,
                "risk_score": risk_value,
                "risk_level": risk_level,
                "action": action
            })
        print("=" * 20, "ИТОГОВАЯ СТАТИСТИКА", "=" * 20)
        print(f"Всего DNS-запросов: {dns_count}")
        print(f"Всего предупреждений: {alert_count}")
        #print("-" * 60)
        
        print("Кол-во запросов по доменам: ")
        for domain_name, count in domain_count.items():
            print(f"{domain_name}: {count}")
        #print("-" * 60)

        print(f"Подозрительные IP-адреса:")
        for number, (ip, count) in enumerate(suspicious_ips.items(), start = 1):
            ip_level = ip_severity[ip]
            risk_score = risk_scores[ip]["score"]
            risk_level = risk_scores[ip]["level"]
            action = risk_scores[ip]["action"]

            print(
                f"{number}. IP: {ip} | "
                f"Кол-во предупреждений: {count} | "
                f"Серьезность: {ip_level} | "
                f"Risk Score: {risk_score} | "
                f"Уровень риска : {risk_level} | "
                f"Действие: {action}"
            )
        print("=" * 61)

        #Папки для отчета
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok = True)

        json_file = reports_dir / "threat_report.json"

        with open (json_file, "w", encoding = "utf-8") as f:
            json.dump(report_data, f, ensure_ascii = False, indent = 4)

        csv_file = reports_dir / "threat_report.csv"

        with open (csv_file, "w", newline = "", encoding = "utf-8-sig") as f:
            if report_data:
                writer = csv.DictWriter(f, fieldnames = report_data[0].keys())
                writer.writeheader()
                writer.writerows(report_data)

        print("JSON-отчет сохранен: ", json_file)
        print("CSV-отчет сохранен: ", csv_file)

        #Папка для графиков
        graphs_dir = Path("graphs")
        graphs_dir.mkdir(exist_ok = True)

        #График DNS-запросов по доменам
        if domain_count:
            plt.figure(figsize = (8,5))
            plt.bar(domain_count.keys(), domain_count.values())
            plt.title("Количество DNS-запросов по доменам")
            plt.xlabel("Домен")
            plt.ylabel("Количество запросов")
            plt.tight_layout()
            plt.savefig(graphs_dir / "dns_requests.png")
            plt.close()

        #График распределения уровней риска
        risk_levels = {}

        for data in risk_scores.values():
            level = data["level"]
            risk_levels[level] = risk_levels.get(level, 0) + 1

        if risk_levels:
            plt.figure(figsize = (8,5))
            plt.bar(risk_levels.keys(), risk_levels.values())
            plt.title("Распределение IP по уровням риска")
            plt.xlabel("Уровень риска")
            plt.ylabel("Количество IP")
            plt.tight_layout()
            plt.savefig(graphs_dir / "risk_distribution.png")
            plt.close()

        print("Графики сохранены в папке:", graphs_dir)

        #Запуск получения данных Vulners
        get_vulners_data()