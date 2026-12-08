/// Explains FreeArc / unarc.dll return codes in clear Turkish.
pub fn explain_unarc_error(code: i32) -> &'static str {
    match code {
        0 => "Başarılı",
        -1 => "Genel sıkıştırma/açma hatası (bozuk arşiv, yetersiz RAM veya antivirüsün CLS aracını engellemesi)",
        -2 => "Desteklenmeyen sıkıştırma metodu veya eksik CLS eklentisi / arc.ini tanımı",
        -3 => "Kullanıcı tarafından iptal edildi",
        -4 => "Bilinmeyen unarc hatası",
        -5 => "Yetersiz bellek (RAM) — RAM sınırını düşürüp (örn. 2048 MB) tekrar deneyin",
        -6 => "Dosya okuma hatası (arşiv dosyası eksik, kilitli veya bozuk)",
        -7 => "Bozuk arşiv verisi (indirme bütünlüğünü / torrent rehash kontrol edin)",
        -8 => "Desteklenmeyen FreeArc arşiv sürümü",
        -9 => "Yanlış arşiv parolası",
        -10 => "Hatalı veya bozuk arşiv başlığı",
        -11 => "Dosya yazma hatası (disk dolu, yazma izni yok veya yol çok uzun/ASCII dışı)",
        -12 => "CRC/hash doğrulama hatası (bozuk dosya veya RAM/XMP kararsızlığı)",
        -14 => "Arşiv dosyası bulunamadı veya açılamadı",
        _ => "Bilinmeyen FreeArc/unarc hata kodu",
    }
}
