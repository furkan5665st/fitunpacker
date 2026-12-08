# Crimson Unpacker

FitGirl, DODI ve genel FreeArc (`.bin`, `.arc`, `.doi`) sıkıştırılmış oyun paketleri için temiz, özgür ve siyah-kırmızı arayüzlü **Rust** tabanlı evrensel açıcı.

## Özellikler

- **Evrensel Inno Setup 5.x / 6.x Ayrıştırıcı:** Orijinal `setup.exe` içindeki sıkıştırılmış runtime motorunu (`unarc.dll`, `arc.ini`, `CLS.ini`, `cls-*`, `razor*`, `fitgirl.md5` vb.) SHA-1 doğrulaması ile çıkarır. Gereksiz Delphi arayüz, müzik, `ISDone.dll` ve `hosts` değiştiricileri tamamen atlar.
- **Otomatik `CLS Global\ -> Local\` Yaması:** `cls-magic2`, `cls-lollypop`, `cls-srep` gibi eklentilerin Yönetici izni olmadan açıldığında verdiği `"Can't create read mapping!"` hatasını ikili dosyaları güvenli şekilde yamalayarak çözer.
- **Çift Mimari İzole Worker (`x86` & `x64`):** `unarc.dll` mimarisini PE başlığından otomatik algılar ve içine gömülü 32-bit veya 64-bit `crimson-worker` sürecini penceresiz (`CREATE_NO_WINDOW`) olarak çalıştırır.
- **Windows Job Object Koruması:** İptal edildiğinde veya pencere kapatıldığında alt süreç ağacının tamamını (`cls-magic2_x64.exe`, `rpf.exe`, `xtool.exe` vb.) temizce sonlandırır.
- **Doğrudan FreeArc Modu:** `setup.exe` olmadan da `ArC\x01` sihirli baytına sahip `.bin`/`.arc`/`.doi` arşivlerini ve yanındaki `unarc.dll` dosyasını otomatik algılayıp açabilir.
- **Yerleşik MD5 & SFV Doğrulayıcı:** `QuickSFV.EXE` olmadan kurulum sonrası dosya bütünlüğünü saf Rust ile doğrular.
- **Siyah-Kırmızı Sade GUI + CLI:** Sürükle-bırak destekli `egui` arayüzü ve otomasyon için `--cli` modu.

## Kullanım

1. GitHub Releases sayfasından `crimson-unpacker.exe` dosyasını indirin ve çalıştırın.
2. `setup.exe` dosyasını veya sıkıştırılmış arşiv klasörünü pencereye sürükleyip bırakın (ya da **Seç** butonlarını kullanın).
3. Hedef kurulum klasörünü seçin, isteğe bağlı RAM/CPU limitini ayarlayın ve **ÇIKARTMAYI BAŞLAT** butonuna basın.

### CLI Modu

```powershell
crimson-unpacker.exe --cli --setup "C:\Oyun\setup.exe" --bins "C:\Oyun" --dest "D:\Games\Oyun" --ram-limit 2048
```

## Derleme (GitHub Actions / Yerel)

Proje push ve `v*` etiketlerinde `.github/workflows/build.yml` üzerinden `windows-latest` ortamında hem 32-bit hem 64-bit worker'ları derleyip tek parça `crimson-unpacker.exe` üretir.
