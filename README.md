# ScannerV3

Yapay zekâ destekli web uygulaması güvenlik açığı taraması ve akıllı raporlama platformu.
İzole yerel Docker laboratuvarındaki 10 tarama motorunu ortak bulgu sözleşmesi, korelasyon,
önce/sonra karşılaştırması ve ISO/IEC 27005 risk değerlendirme yaklaşımıyla birleştirir.

## Geliştirme

`.env.example` dosyasını `.env` olarak kopyala ve seçilen sağlayıcı için anahtarı gir:
`LLM_PROVIDER=gemini` ile `GEMINI_API_KEY`, ya da `LLM_PROVIDER=openai` ile
`OPENAI_API_KEY`. Anahtarı kaynak koda veya sohbete ekleme. Demo bekleme süresi 15 saniyedir;
üretim için `SCAN_COOLDOWN_SECONDS` değerini artır:

```bash
docker compose up --build -d
```

Arayüz `http://localhost:5173`, FastAPI `http://localhost:8000`, API belgeleri
`http://localhost:8000/docs` adresindedir. Frontend container'ı API isteklerini içeriden
`api:8000` adresine yönlendirir. Geliştirme sırasında frontend'i yerel çalıştırmak için:

```bash
npm ci
npm run dev
```

Seçilen LLM sağlayıcısı bulguları analiz etmek için kullanılır (OpenAI modeli `gpt-4o-mini`).
Anahtar eksik, kimlik doğrulama/kota hatası veya bağlantı sorunu varsa görev `failed` olur;
yedek rapor oluşturulmaz. Her iki sağlayıcıda da gerçek anahtar `.env` dosyasında tutulmalı.

Servisleri durdurmak için:

```bash
docker compose down
```

## Hedef allowlist'i

Varsayılan `.env.example` `http://juice-shop:3000` ve `http://vuln-lab:8081` hedeflerini içerir. Backend hedefi
tarama isteğinde ve Celery worker işi çalıştırmadan önce tekrar doğrular. Yalnızca portu
belirtilmiş, yerel Docker servis adı biçimindeki HTTP(S) adresleri kabul edilir; IP adresleri,
genel alan adları, URL yolları, sorgular ve allowlist dışında kalan adresler `403` ile
reddedilir. Birden fazla hedef virgülle ayrılarak yazılabilir; her biri ayrı bir Docker servis
adı ve port olmalıdır.

`vuln-lab` yalnızca iç ağa bağlanan, host portu yayımlanmayan kasıtlı zayıf bir eğitim
uygulamasıdır. Başlık, çerez, açık test rotası ve yansıtmalı query/form kontrolleri üretir.
Veritabanı, Redis, ZAP, Juice Shop ve vuln-lab yalnızca `internal: true` Docker ağı üzerindedir.
Worker aynı ağa ek olarak Gemini raporlaması için erişim ağına bağlanır; hedef tarama
politikası yine yalnızca allowlist'teki yerel Docker servisini kabul eder. API ve frontend
yalnızca `127.0.0.1:8000` ve `127.0.0.1:5173` portlarında yayımlanır. Redis, PostgreSQL,
ZAP ve Juice Shop portları hosta açılmaz.

İki hedef de aynı 10 motorlu Celery akışını kullanır. Nmap Juice Shop'ta ilk 100 TCP portunu,
ikinci laboratuvarda ise yalnızca hedef servis portunu `-sV` ve düşük etkili HTTP/TLS NSE
kontrolleriyle inceler. Shodan ve Observatory
yalnızca genel hedefler için tasarlanmıştır; özel yerel hedeflerde dış API sorgusu atlanır.
Rapor motor bulgularını URL/yol/parametre/türe göre korele eder; birden fazla motorca teyit
edilenleri yüksek güvenle işaretler ve zayıf tekil info/low gözlemlerini yanlış alarm adayı
olarak ayrı gösterir. Rapor ekranında ciddiyet/OWASP grafikleri, tarama geçmişi, karşılaştırma,
PDF ve UTF-8 TXT çıktıları bulunur.

## Raporlar

LLM raporu her bulgu için konumu, tehdit senaryosunu, CIA etkilerini, iş sürekliliği
etkisini, olasılık ve risk gerekçesini, risk işleme yaklaşımını ve uygulanabilir kısa/uzun
vadeli aksiyonları içerir. ISO/IEC 27005 risk seviyesi, bulgu olasılığı ile en yüksek CIA
etkisinin çarpıldığı açıkça belgelenmiş proje matrisinden hesaplanır; standart tarafından
zorunlu tutulan evrensel bir sayısal formül olduğu iddia edilmez. Rapor ekranından aynı
detaylar yedi bölümlü PDF veya tam içerikli UTF-8 metin (`.txt`) olarak indirilebilir.

## Render

`render.yaml` Blueprint'i FastAPI, Celery worker, statik React arayüzü, Redis, PostgreSQL
ve yalnızca özel ağdan erişilen vuln-lab servisini tanımlar. Deploy öncesinde Render
Dashboard'da `LLM_PROVIDER` ile eşleşen API anahtarını girin. PostgreSQL bağlantı URL'si
SQLAlchemy psycopg3 biçimine dönüştürülür.

## İş kuyruğu

FastAPI tarama işini Redis üzerinden Celery kuyruğuna gönderir; worker hedef allowlist'ini
işlem başlamadan yeniden kontrol eder. Tarama işlerinin durumu ve raporları PostgreSQL'de
saklanır. Zaman aşımı ve kaynak sınırları kararlılık için korunur.

Testler:

```bash
docker compose exec api python -m unittest discover -s tests
```
