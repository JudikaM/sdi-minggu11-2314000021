# Panduan Praktikum SDI Minggu 11

**DevSecOps: runtime secret, least privilege, SBOM, dan vulnerability gate**  
Mata kuliah TI247010, pengampu Agus Barlianto, M.Kom.

## Hasil akhir

Anda menghasilkan bukti bahwa aplikasi membaca API key latihan saat runtime, menolak akses tanpa key, tetap berfungsi dengan hak container terbatas, serta memiliki SBOM dan laporan vulnerability untuk image yang dapat ditelusuri. Anda kemudian memberi keputusan policy dengan alasan.

Ini kelanjutan aplikasi minggu 10, tetapi folder dan project Docker dibuat terpisah agar environment serta bukti minggu 10 tidak tertimpa. Pakai hanya layanan lokal latihan, tanpa credential atau data production nyata. Endpoint autentikasi yang ditambahkan hanya `/admin/check`; kontrak biaya dan endpoint lama tetap berlaku. Server HTTP pustaka standar ini digunakan untuk pembelajaran, bukan rekomendasi server production.

## 1. Persiapan sebelum kelas

1. Ekstrak `Starter_Code_SDI_Minggu_11.zip`. Buka terminal pada folder `sdi-minggu11`.
2. Gunakan Python 3.12, Docker daemon aktif, Linux containers, dan plugin Compose yang mendukung `up --wait`. Pada Windows, gunakan Docker Desktop dengan integrasi WSL 2 dan jalankan praktikum dari folder home WSL, misalnya `~/sdi-minggu11`.
3. Siapkan port 8083. Layanan minggu 10 memakai port lain sehingga dapat dipertahankan.
4. Unduh awal base image dan scanner sebelum kelas:

```bash
python --version
docker version
docker compose version
docker pull python:3.12-slim
docker pull aquasec/trivy:0.76.2
```

Pada perangkat yang memakai nama interpreter berbeda, ganti `python` dengan `python3` atau `py -3.12` secara konsisten. Tidak ada paket pip tambahan yang harus dipasang. Trivy berjalan sebagai container dan memerlukan internet untuk database kerentanan. Versi `0.76.2` dipilih berdasarkan release resmi yang diperiksa 13 November 2026; ini bukan instruksi memakai tag `latest`.

Semua perintah dijalankan satu per satu. Jangan memakai opsi Python `-O`, karena beberapa pemeriksaan praktikum memakai assertion. Jalankan satu operator per folder praktikum; starter bukan orchestrator deployment paralel.

## 2. Berkas yang digunakan

| Berkas | Fungsi |
|---|---|
| `app.py` | Fungsi biaya dan HTTP server, ditambah pembacaan key runtime |
| `smoke.py` | Pemeriksaan fungsi yang diwarisi dari minggu 10 |
| `compose.security.yaml` | Runtime non-root, read-only, capabilities terbatas, secret mount |
| `Dockerfile` | Build image dan pengujian aplikasi |
| `security_lab.py` | Otomasi eksperimen dan pengaitan bukti |
| `policy.py` | Evaluasi laporan vulnerability |
| `test_app.py`, `test_security.py` | Pengujian fungsi dan autentikasi HTTP |
| `test_policy.py`, `test_scan_state.py` | Pengujian keputusan gate dan penolakan bukti yang berubah |
| `fixtures/*.json` | Laporan buatan khusus latihan policy, bukan hasil scan nyata |
| `.gitignore`, `.dockerignore` | Mengecualikan secret, runtime dan evidence |

Anda tidak perlu menyalin script registry/deployment minggu 10 ke folder ini. Starter memakai image lokal untuk latihan keamanan. Pemindaian dilakukan dari arsip `docker image save`; scanner tidak diberi akses socket Docker.

## 3. Pemeriksaan kode tanpa Docker

```bash
python -m unittest -v test_app test_security test_policy test_scan_state
```

Expected: **20 metode test lulus**, beberapa dengan subtest. Enam metode mencakup kontrak biaya dan HTTP lama, lima autentikasi/key, lima policy, dan empat keterkaitan bukti scan. Sebagian uji provenance memakai berkas fixture sementara, bukan Docker/Trivy nyata.

Kontrak biaya tetap seperti minggu 9–10: transaksi < Rp50.000 bebas biaya; mulai Rp50.000 biaya 1% dibulatkan ke bawah, maksimum Rp5.000. Fokus minggu ini ialah kontrol keamanan, bukan mengubah rumus bisnis.

## 4. Eksperimen A — Runtime secret dan hardening

### A1. Menyiapkan key latihan

```bash
python security_lab.py prepare
```

Script membuat `.secrets/demo_api_key.txt` dengan nilai acak dan tidak menampilkannya. Jika key sudah ada, `prepare` mempertahankannya. Jangan menyalin nilai key ke screenshot, URL, commit, pesan, atau laporan. `.secrets` dikecualikan dari Git dan build context.

Pada Linux/WSL, direktori `.secrets` dibatasi mode 0700. File dibuat dapat dibaca oleh user container non-root karena Compose lokal memakai bind mount file. Akses host dibatasi oleh direktori induk. Perilaku permission pada folder Windows/NTFS dapat berbeda; gunakan folder home WSL. Ini pengaturan key latihan lokal, bukan rancangan secret store production.

Potongan Compose:

```yaml
environment:
  API_KEY_FILE: /run/secrets/demo_api_key
secrets:
  - demo_api_key
```

`API_KEY_FILE` berisi **path**, bukan nilai key. File source didefinisikan di bagian `secrets` paling luar. Aplikasi membaca file ketika proses mulai. Sekadar membuat nama environment variable berakhiran `_FILE` tidak otomatis membuat aplikasi bisa membaca file; kode `read_api_key()` yang melakukannya.

### A2. Build dan menjalankan image

```bash
python security_lab.py build
python security_lab.py up
python security_lab.py check
```

Build memakai versi aplikasi `1.1.0`, menjalankan test host, lalu build Docker yang menjalankan test aplikasi lagi. Image diekspor ke `.runtime/image.tar`. Metadata `.runtime/image.json` mencatat image ID dan SHA-256 arsip. Compose memakai image ID tersebut agar tidak bergantung pada tag yang dapat dipindahkan. Nilai image ID lokal berbeda konsep dengan registry manifest digest pada minggu 10; keduanya dicatat sesuai objeknya, bukan disamakan.

Layanan tersedia di `http://127.0.0.1:8083`. Project Compose bernama `sdi11`. Pemeriksaan `check` mencakup:

| Bukti | Expected outcome |
|---|---|
| Smoke fungsi lama | PASS |
| `/admin/check` tanpa key | HTTP 401 |
| Key salah | HTTP 401 |
| Key benar dari file runtime | HTTP 200, body hanya `authorized: true` |
| Image container | Sama dengan image ID kandidat |
| UID proses | 10001 |
| Read-only root filesystem | Aktif pada Docker inspect |
| Capabilities | ALL dropped |
| `no-new-privileges` | Aktif |
| Tulis `/app` | Ditolak |
| Tulis `/tmp` | Berhasil pada tmpfs yang sengaja disediakan |

Anda dapat membuka `/admin/check` di browser untuk melihat 401, tetapi pengujian dengan key dilakukan script lewat header agar nilai tidak muncul di URL atau perintah terminal. Aplikasi tidak mencetak header key. Jangan menambahkan log header/request lengkap saat debugging.

Hasil yang tidak mengandung nilai secret disimpan sebagai `evidence/runtime-check.json`. Sebelum memberi label PASS, baca error jika salah satu pemeriksaan gagal. Health 200 saja tidak membuktikan bahwa file secret dapat dibaca atau autentikasi bekerja.

### A3. Rotasi key latihan

```bash
python security_lab.py rotate
python security_lab.py check
```

Script menyimpan key lama hanya di memori proses, membuat key baru, dan memaksa container dibuat ulang. Expected: key lama HTTP 401, key baru HTTP 200. File `evidence/rotation.json` berisi status saja, tanpa nilai key.

Mengapa perlu memuat ulang? Aplikasi ini membaca key saat startup. Mengubah file host tanpa restart/recreate belum tentu mengganti nilai yang telah disimpan proses di memori. Rotasi ini sengaja memakai satu key dan dapat memberi jeda singkat. Jangan menyebutnya rotasi zero downtime.

## 5. Eksperimen B — SBOM dan scan image yang sama

```bash
python security_lab.py scan
```

Script melakukan langkah berikut:

1. Memeriksa SHA-256 arsip image terhadap metadata build.
2. Mengambil image scanner versi yang dipilih dan memakai referensi digest hasil pull untuk eksekusi.
3. Memasang folder input read-only dan folder report sebagai output. Socket Docker tidak di-mount ke scanner.
4. Membuat `evidence/sbom.cdx.json` dari arsip image.
5. Membuat `evidence/vulnerabilities.json` dengan vulnerability scanner.
6. Memeriksa format hasil dan kesesuaian image ID laporan.
7. Mencatat waktu, versi scanner/info database yang tersedia, hash report, hash SBOM dan hash arsip pada `evidence/scan-manifest.json`.

Jika unduhan database, scan atau validasi gagal, status manifest menjadi `ERROR`. Laporan lama tidak boleh digunakan untuk menyatakan scan baru berhasil. Rebuild juga mengubah status scan menjadi `NOT_SCANNED` sampai bukti untuk kandidat baru selesai.

### Perintah Trivy yang dijalankan

Di dalam container scanner, alur utamanya setara dengan:

```bash
trivy image --input /input/image.tar --format cyclonedx --output /reports/sbom.cdx.json
trivy image --input /input/image.tar --scanners vuln --format json --exit-code 0 --output /reports/vulnerabilities.json
```

Kedua perintah ini merupakan penjelasan; dari terminal host cukup jalankan `security_lab.py scan`. Path `/input` dan `/reports` adalah path di dalam container scanner.

CycloneDX default pada contoh ini berisi inventaris komponen, sedangkan report JSON kedua berisi vulnerability. Exit 0 pada pengumpulan laporan sengaja belum menentukan kelulusan policy. Perintah `gate` di langkah berikut yang mengambil keputusan.

Pemindaian ini mencari vulnerability komponen image, bukan secret scanning atau audit seluruh source. Key runtime tidak berada pada image/arsip input. SBOM dapat memuat detail paket internal; bagikan sesuai kebutuhan penilaian, tanpa file secret.

### Hal yang harus dibaca

- Pilih tiga komponen dari `components` SBOM. Catat nama, versi, dan identifier yang tersedia.
- Cocokkan image ID pada metadata laporan dengan `.runtime/image.json`.
- Jika ada temuan, pilih paling banyak tiga untuk dianalisis: package, versi terpasang, severity, ID advisori, FixedVersion, dan tindakan.
- Jika tidak ada HIGH/CRITICAL, jelaskan keterbatasan cakupan dan waktu scan. Jangan membuat temuan fiktif agar tabel terisi.
- Bila info versi scanner mencantumkan timestamp database, catat timestamp itu. Jika tidak tersedia, tulis tidak tersedia; jangan menggantinya dengan tanggal scan seolah tanggal database sama.

## 6. Eksperimen C — PASS, BLOCK, dan ERROR

### C1. Latihan dengan fixture yang tersedia

Sebelum menjalankan, prediksi keputusan dan exit status masing-masing:

```bash
python policy.py fixtures/pass.json
python policy.py fixtures/block.json
python policy.py fixtures/incomplete.json
```

| Fixture latihan | Isi | Expected |
|---|---|---|
| `pass.json` | Satu entri MEDIUM | PASS, exit 0 |
| `block.json` | Satu entri HIGH dengan versi perbaikan tersedia | BLOCK, exit 1 |
| `incomplete.json` | Tidak ada hasil scan valid | ERROR, exit 2 |

Semua ID `TRAINING-...` adalah buatan untuk pembelajaran, bukan CVE atau hasil Trivy nyata. Fixture tidak menjadi bukti scan image Anda. Perubahan severity fixture boleh digunakan untuk memahami policy, tetapi tidak untuk mengubah hasil scan nyata.

### C2. Policy untuk laporan aktual

```bash
python security_lab.py gate
```

Script memeriksa status scan, image ID, dan hash berkas sebelum mengevaluasi severity. Bukti yang berubah menyebabkan ERROR. Hash dan manifest lokal ini mendukung keterlacakan selama sumbernya tepercaya; pihak yang dapat mengganti semua berkas sekaligus masih memerlukan kontrol kepercayaan terpisah. Ini bukan tanda tangan digital.

Aturan kelas: semua HIGH dan CRITICAL memblokir promosi, termasuk yang belum mempunyai FixedVersion. LOW/MEDIUM/UNKNOWN tetap dicatat untuk review. Expected keputusan aktual tidak ditetapkan sebelumnya karena base image dan database scanner berubah.

Untuk melihat exit status, jalankan segera setelah gate: `echo $?` di bash/WSL atau `$LASTEXITCODE` di PowerShell. Status 1 berarti kandidat BLOCK, bukan alatnya tidak berhasil dijalankan; status 2 berarti pemeriksaan belum sah/selesai. `evidence/gate.json` mencatat hasil tanpa secret.

Starter minggu 11 tidak menjalankan promosi production. Jangan menganggap runtime latihan pada port 8083 sebagai bukti bahwa gate telah terintegrasi dengan `lab.py` minggu 10. Dalam pipeline terintegrasi, langkah promosi harus bergantung pada gate exit 0.

## 7. Perbaikan dan penilaian risiko

Jika gate BLOCK:

1. Cari komponen dan advisori penyebabnya, bukan sekadar total temuan.
2. Tentukan apakah ada update base image/dependency yang relevan. `build` menggunakan `--pull`, tetapi ini tidak menjamin seluruh vulnerability langsung memiliki perbaikan.
3. Jika image diperbaiki, lakukan build, test, scan dan gate kembali. Simpan bukti sebelum dan sesudah di lampiran terpisah; hasil baru menimpa folder evidence aktif.
4. Jika belum ada fix atau keputusan membutuhkan pengecualian, usulkan kontrol sementara, penanggung jawab, dan jadwal review kepada dosen. Starter tidak menyediakan bypass diam-diam.

Nilai aktivitas ditentukan oleh ketepatan implementasi dan analisis, bukan kewajiban mencapai nol vulnerability. Mahasiswa dengan hasil BLOCK yang dijelaskan secara tepat tetap dapat memenuhi unsur penilaian. Jangan menyunting report aktual atau memakai `--ignore-unfixed` hanya untuk mengejar PASS.

## 8. Laporan individual dan rubrik

Unggah laporan maksimal 3 halaman dan lampiran bukti ke eLearning. Tenggat mengikuti aktivitas kelas. Isi:

1. Nama/NIM, tautan repo/branch, commit source, versi Python/Docker/Compose dan scanner.
2. Bukti runtime secret dan rotasi tanpa menampilkan nilai key.
3. Ringkasan hasil hardening dan penjelasan mengapa `/tmp` tetap dapat ditulis.
4. Identitas image dan hash arsip; tiga contoh komponen SBOM; keterkaitan ke laporan scan.
5. Analisis paling banyak tiga temuan aktual atau penjelasan jika tidak ada temuan relevan.
6. Tabel keputusan ketiga fixture, keputusan gate aktual, dan tindakan berikutnya.
7. Pengungkapan bantuan AI serta pemeriksaan yang Anda lakukan sendiri jika digunakan.

Lampiran: `runtime-check.json`, `rotation.json`, SBOM, report vulnerability, `scan-manifest.json`, dan `gate.json`, serta log seperlunya. **Jangan unggah `.secrets`, nilai key, `.runtime/image.tar`, cache scanner, atau seluruh runtime folder.** Arsip image dapat besar dan bukan lampiran yang diminta. Metadata build tanpa secret boleh disalin sebagai bukti.

| Aspek | Poin |
|---|---:|
| Secret terpisah, akses benar, dan rotasi terverifikasi | 25 |
| Least privilege dan bukti hardening | 20 |
| SBOM serta keterlacakan image/laporan | 20 |
| Scan, keputusan policy, dan analisis tindakan | 25 |
| Laporan dan penjelasan individual | 10 |
| **Total** | **100** |

Siapkan penjelasan 2 menit: dosen memilih satu bukti dan mahasiswa menjelaskan makna serta keterbatasannya. RPS minggu 11 memberi bobot aktivitas 5%; penerapan rubrik mengikuti kontrak kelas dan tidak mengubah bobot UTS.

## 9. Troubleshooting

| Gejala | Pemeriksaan |
|---|---|
| Docker hanya menampilkan Client | Jalankan daemon/Docker Desktop, cek integrasi WSL |
| File key permission denied | Gunakan folder home WSL, jalankan `prepare`, periksa permission host tanpa mencetak nilai |
| App gagal startup saat file secret salah/hilang | Pastikan `prepare`, path Compose, dan mount benar; startup menolak file tidak valid |
| Health 200 tetapi check gagal | Baca tahap autentikasi, smoke, identitas image atau hardening yang gagal |
| Port 8083 dipakai | Hentikan layanan latihan lain yang memakai port itu |
| Report belum ada/scan ERROR | Periksa unduhan database, internet dan log Trivy; jangan mengklaim nol temuan |
| Schema atau image ID tidak cocok | Cocokkan versi alat, target arsip, metadata dan report; hentikan persetujuan sampai jelas |
| Gate BLOCK walau FixedVersion kosong | Sesuai policy kelas, unfixed HIGH/CRITICAL tetap diblokir |
| Bukti lama ditolak setelah rebuild | Buat SBOM/scan untuk kandidat baru |

### Menghentikan layanan

```bash
python security_lab.py down
```

Perintah hanya menghentikan project `sdi11`. Folder evidence, key lokal dan cache scanner dipertahankan. Setelah tidak dibutuhkan, hapus key latihan melalui pengelola file lokal; jangan memakai credential ini untuk layanan lain.

## 10. Jalur cadangan dan batas pemeriksaan paket

Jika Docker atau internet belum tersedia, kerjakan 20 test Python dan latihan fixture. Laporkan bagian yang belum dijalankan. Fixture tidak menggantikan SBOM atau scan image nyata; lengkapi bagian container ketika sarana tersedia sesuai arahan dosen.

Kode Python dan test diverifikasi pada Python 3.12.14. **Docker/Trivy tidak tersedia pada lingkungan penyusunan**, sehingga build image, Compose hardening, mount secret, rotasi container, dan scan end-to-end belum diuji di sini. Lakukan preflight di laptop/lab sebelum kelas. Hasil di tabel adalah expected outcome, bukan log Docker yang diklaim sudah diperoleh. Temuan scanner aktual harus berasal dari eksekusi mahasiswa/dosen.

## Referensi

- Materi pendamping: `Materi_SDI_Minggu_11_DevSecOps.md`.
- Docker secrets: https://docs.docker.com/compose/how-tos/use-secrets/
- Docker Compose services: https://docs.docker.com/reference/compose-file/services/
- Trivy SBOM: https://trivy.dev/docs/latest/supply-chain/sbom/
- Trivy image CLI: https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_image/
- Trivy scanner/exit code: https://trivy.dev/docs/latest/configuration/others/
- Trivy release pilihan: https://github.com/aquasecurity/trivy/releases/tag/v0.76.2

Dokumentasi diperiksa 13 November 2026.
