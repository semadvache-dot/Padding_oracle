Визуализатор уязвимостей криптографических протоколов (модуль Padding Oracle)
Практическая часть по атаке Padding Oracle на режим AES-CBC с дополнением PKCS#7 и проверке защиты Encrypt-then-MAC (HMAC-SHA256).

Состав репозитория:
- dvizhok_padding_oracle.py — ядро шифрования, оракул и пошаговый симулятор атаки с журналом состояний.
- api_ledovskaya.py — FastAPI-сервис с интерактивной страницей документации.
- requirements.txt — зафиксированные зависимости проекта.
- README.txt — инструкция по установке и запуску.


Иснтрукция (требуется Python 3.11 или 3.12):
1. Создайте папку на рабочем столе и закиньте туда все файлы из репозитория. Зайдите в папку и нажмите Open in Terminal.
2. В открывшемся cmd окне вводите поочерёдно:

py -3.12 -m venv .venv
## либо в зависимости от версии (py -3.11 -m venv .venv)
## затем может понадобиться (Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass)
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn api_ledovskaya:prilozhenie --reload

3. Зайдите в браузер и перейдите по ссылке http://127.0.0.1:8000/ledovskaya/docs
