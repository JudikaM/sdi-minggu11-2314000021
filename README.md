# Starter SDI Minggu 11

Kelanjutan mandiri dari aplikasi minggu 10. Simpan folder ini terpisah.

1. Baca `Materi_SDI_Minggu_11_DevSecOps.md` untuk konsep.
2. Ikuti `Panduan_Praktikum_SDI_Minggu_11.md` untuk persiapan, eksperimen, bukti dan rubrik.
3. Jalankan dari terminal pada folder ini, dengan Python 3.12 dan Docker Linux containers.

```bash
python -m unittest -v test_app test_security test_policy test_scan_state
python security_lab.py prepare
python security_lab.py build
python security_lab.py up
python security_lab.py check
python security_lab.py rotate
python security_lab.py scan
python security_lab.py gate
```

Perintah dijalankan satu per satu. Hasil gate aktual dapat PASS, BLOCK atau ERROR.
Fixture di folder `fixtures` adalah laporan buatan khusus latihan policy.
Jangan unggah key `.secrets`, cache atau arsip image `.runtime/image.tar`.

Kode Python diverifikasi pada Python 3.12.14. Docker/Trivy end-to-end belum
dijalankan pada lingkungan penyusunan. Lakukan preflight di laptop/lab.
