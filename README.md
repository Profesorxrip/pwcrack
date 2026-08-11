# pwcrack

Eğitim / CTF amaçlı, komut satırından çalışan **kaba kuvvet (brute-force)**
şifre/hash kırma aracı. Python ile yazılmıştır, ek işlemci (multiprocessing)
desteğiyle paralel arama yapabilir.

> ⚠️ **Yasal kullanım uyarısı**
> Bu araç yalnızca aşağıdaki durumlar için tasarlanmıştır:
> - CTF yarışmaları / güvenlik eğitimi
> - Kendinize ait hash veya şifrelerin kurtarılması
> - Açıkça yazılı izin verilmiş (yetkilendirilmiş) pentest çalışmaları
>
> Başkasına ait hesap veya sisteme izinsiz erişmeye çalışmak suçtur.
> `crack` komutu her çalıştırıldığında bu uyarıyı gösterir ve onay ister.

## Özellikler

- **Kaba kuvvet** arama: belirlenen karakter kümesi (charset) ve uzunluk
  aralığında tüm kombinasyonları dener.
- Desteklenen hash türleri: `md5`, `sha1`, `sha256`, `sha512`, `bcrypt`,
  `scrypt`.
- Hash formatından otomatik tür tespiti (`--type auto`, varsayılan).
- `--workers N` ile çoklu süreçte (multiprocessing) paralel tarama.
- `keyspace` komutu ile denemeye başlamadan arama uzayının büyüklüğünü
  hesaplama (ne kadar süreceğini kestirmeye yardımcı olur).
- Yerleşik charset preset'leri: `digits`, `lower`, `upper`, `lower+digits`,
  `alnum`, `alnum+special`; `--charset-custom` ile özel karakter kümesi.

## Kurulum

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# veya paket olarak:
pip install -e .
```

Python 3.10+ gereklidir (`hashlib.scrypt` ve `X | None` tip söz dizimi
kullanılır).

## Kullanım

### Arama uzayını önceden hesaplama

Kırmaya başlamadan önce kaç kombinasyon deneneceğini görün:

```bash
python -m pwcrack keyspace --charset alnum --min-len 1 --max-len 5
```

### MD5 / SHA1 / SHA256 / SHA512 kırma

```bash
python -m pwcrack crack \
  --hash 5f4dcc3b5aa765d61d8327deb882cf99 \
  --type md5 \
  --charset lower+digits \
  --min-len 1 --max-len 5 \
  --workers 4
```

`--type auto` (varsayılan) hex uzunluğuna bakarak md5/sha1/sha256/sha512'yi
otomatik tahmin etmeye çalışır; emin değilseniz `--type` ile açıkça belirtin.

### bcrypt kırma

```bash
python -m pwcrack crack \
  --hash '$2b$12$KIXQ4Yy3例ornekhashdegeri...' \
  --type bcrypt \
  --charset digits \
  --min-len 1 --max-len 4
```

bcrypt kasıtlı olarak yavaş tasarlanmıştır; uzunluk aralığını küçük tutun.

### scrypt kırma

`hashlib.scrypt` çıktısı standart bir metin formatı içermediğinden, salt ve
parametreleri ayrıca vermeniz gerekir:

```bash
python -m pwcrack crack \
  --hash <hedef-digest-hex> \
  --type scrypt \
  --salt <salt-hex> \
  --n 16384 --r 8 --p 1 --dklen 32 \
  --charset digits --min-len 1 --max-len 5
```

### Otomatik onay (script içinde kullanım)

Etkileşimli onayı atlamak için `--yes` ekleyin (yalnızca yetkili
ortamlarda / kendi testlerinizde kullanın):

```bash
python -m pwcrack crack --hash ... --type md5 --yes
```

## Nasıl çalışır?

Arama uzayındaki her aday kelimeye sıralı bir **global indeks** atanır
(`pwcrack/bruteforce.py::index_to_word`). Bu, iş parçacıkları/süreçler
arasında aday kelimeleri çakışma olmadan aralıklara bölmeyi mümkün kılar:
`--workers N` verildiğinde arama uzayı eşit parçalara (chunk) ayrılır ve
`ProcessPoolExecutor` ile paralel taranır; şifre bulunduğunda kalan
görevler iptal edilir.

Hızlı hash'ler (md5/sha1/sha256/sha512) için çoklu süreç belirgin bir hız
kazancı sağlar. bcrypt/scrypt gibi kasıtlı yavaş hash'lerde asıl darboğaz
CPU'daki tekil hash hesaplama maliyetidir; yine de `--workers` faydalıdır
ama arama uzayını küçük tutmak (kısa uzunluk, dar charset) çok daha
önemlidir.

## Testler

```bash
pip install pytest
pytest
```

## Proje yapısı

```
pwcrack/
  __init__.py      # paket bilgisi
  charset.py        # charset preset'leri
  hashers.py         # hash doğrulama (verifier) fonksiyonları
  bruteforce.py      # indeks<->kelime, arama motoru, multiprocessing
  cli.py             # argparse tabanlı komut satırı arayüzü
  __main__.py         # `python -m pwcrack` giriş noktası
tests/                # pytest testleri
```

## Sınırlamalar

- Yalnızca kaba kuvvet destekler; sözlük (wordlist) saldırısı bu sürümde
  yer almaz.
- bcrypt/scrypt gibi yavaş hash'lerde büyük arama uzayları pratik olarak
  çok uzun sürebilir — bu algoritmaların tasarım amacı budur.
- Eğitim/CTF odaklıdır; üretim ortamındaki güvenlik denetimleri için
  yerleşik, olgunlaşmış araçlar (örn. hashcat, john the ripper) tercih
  edilmelidir.
