# SDI Minggu 11: DevSecOps Dasar

Repositori ini adalah tugas praktikum Software Deployment and Implementation (TI247010) yang dibimbing Bapak Agus Barlianto, M.Kom.

Saya Judika Marpaung (NIM 2314000021), mahasiswa S1 Teknik Informatika, Fakultas Teknologi Informasi, Perbanas Institute Jakarta.

## Isi proyek

Aplikasinya masih layanan biaya koperasi dari minggu sebelumnya, dengan kontrak yang sama: nominal di bawah Rp50.000 gratis, mulai Rp50.000 dikenai 1% dibulatkan ke bawah dengan batas Rp5.000. Minggu ini aplikasinya tidak diubah. Yang saya kerjakan adalah kontrol keamanan di sekitarnya:

- API key latihan diberikan saat runtime lewat file secret, bukan disimpan di image;
- container berjalan dengan hak seminimal mungkin;
- image dipindai, dibuatkan SBOM, dan hasilnya diputuskan oleh policy gate.

Satu-satunya endpoint baru adalah `/admin/check`, yang hanya menjawab `authorized: true` kalau header `X-API-Key` cocok.

## Lingkungan

Ubuntu 26.04 di WSL 2, Python 3.12.16, Docker 29.9.3, Docker Compose v5.7.1, dan Trivy 0.76.2 yang dijalankan sebagai container dengan referensi digest. Layanan berjalan di `http://127.0.0.1:8083`.

## Cara menjalankan

Dari folder repositori, satu perintah per langkah:

```bash
python -m unittest -v test_app test_security test_policy test_scan_state
python security_lab.py prepare   # membuat key latihan di .secrets/, nilainya tidak ditampilkan
python security_lab.py build     # test, docker build --pull, ekspor ke .runtime/image.tar
python security_lab.py up
python security_lab.py check
python security_lab.py rotate
python security_lab.py check
python security_lab.py scan      # SBOM + laporan kerentanan dari arsip image
python security_lab.py gate      # exit 0 = PASS, 1 = BLOCK, 2 = ERROR
```

Folder `.secrets/`, `.runtime/`, dan `evidence/` sengaja tidak ikut di repositori.

## Hasil

**Runtime secret.** Tanpa key dan dengan key salah, `/admin/check` menjawab 401. Dengan key dari file runtime jawabannya 200. Setelah `rotate`, key lama ditolak dan key baru diterima. Rotasinya memakai satu key dan me-recreate container, jadi ada jeda singkat; ini bukan rotasi tanpa downtime. Saya juga memastikan `/run/secrets` tidak ada di image kalau dijalankan tanpa Compose, jadi key benar-benar hanya masuk saat runtime.

**Hardening.** Container berjalan sebagai UID 10001, root filesystem read-only, semua capability di-drop, dan `no-new-privileges` aktif. Menulis ke `/app` ditolak. Menulis ke `/tmp` tetap bisa karena `/tmp` adalah tmpfs 16 MB yang sengaja disediakan (`noexec`, `nosuid`), sebab Python dan banyak pustaka butuh tempat file sementara.

**Scan dan gate.** SBOM CycloneDX 1.7 berisi 89 komponen. Gate memutuskan **BLOCK**: tidak ada CRITICAL, tetapi ada temuan HIGH yang semuanya berasal dari paket Debian 13.8 di base image `python:3.12-slim`, bukan dari kode aplikasi.

## Dua perubahan yang saya buat

**1. Pencocokan image ID dengan laporan Trivy.** Scan pertama saya selalu berakhir `ERROR: image ID pada laporan berbeda`. Setelah saya telusuri, Docker Desktop memakai containerd image store, sehingga `docker image inspect` mengembalikan digest OCI index, sedangkan Trivy melaporkan digest config. Keduanya merujuk ke image yang sama, tetapi objeknya berbeda. Sekarang `build` juga mencatat `config_digest` yang dibaca dan diverifikasi dari arsip image, lalu `scan` dan `gate` mencocokkan laporan dengan digest itu. Saya menambah empat test untuk perilaku ini, jadi totalnya 24 test.

Hal menarik yang saya temukan: setiap build ulang menghasilkan digest index baru walaupun isi image sama, sedangkan digest config tetap. Jadi untuk mengaitkan laporan scan dengan isi image, digest config lebih tepat.

**2. Patch paket OS saat build.** Dari 54 temuan HIGH pada scan pertama, hanya satu yang sudah punya versi perbaikan: CVE-2026-124851 pada `libzstd1`. Saya menambahkan `apt-get upgrade` di Dockerfile sebelum beralih ke user non-root. Hasilnya HIGH turun menjadi 53 dan tidak ada lagi temuan yang punya FixedVersion. Sisanya menunggu perbaikan dari Debian, jadi gate tetap BLOCK. Saya tidak memakai `--ignore-unfixed` dan tidak menyunting laporan untuk mengejar PASS.

## File di repositori

- `app.py`: fungsi biaya, server HTTP, dan pembacaan key dari `API_KEY_FILE`.
- `compose.security.yaml`: user non-root, read-only, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, dan secret mount.
- `Dockerfile`: build image, patch paket OS, dan test di dalam build.
- `security_lab.py`: otomasi eksperimen dan pengaitan bukti lewat hash.
- `policy.py`: aturan gate kelas, yaitu semua HIGH/CRITICAL memblokir.
- `test_*.py`: test fungsi, autentikasi, policy, dan keterkaitan bukti scan.
- `fixtures/`: laporan buatan untuk latihan policy, bukan hasil scan nyata.
