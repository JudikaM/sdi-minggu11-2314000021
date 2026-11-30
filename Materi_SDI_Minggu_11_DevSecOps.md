# SDI Minggu 11 — DevSecOps Dasar

**Software Deployment and Implementation — TI247010, 3 SKS**  
Pengampu: Agus Barlianto, M.Kom.  
Topik: secrets management, least privilege, SBOM, supply-chain security, dan vulnerability scanning.

## 1. Posisi materi dalam perkuliahan

Minggu 9 membuktikan bahwa pipeline menjalankan test dan menghasilkan kandidat yang dapat ditelusuri. Minggu 10 menambahkan registry, deployment, verifikasi transaksi, serta rollback. Minggu 11 menilai apakah kandidat dan konfigurasinya memenuhi kebijakan keamanan sebelum promosi.

Sesuai RPS minggu 11, Sub-CPMK 4, mahasiswa melakukan hardening dan membuat laporan pemindaian. Capaian pertemuan ini:

1. Memisahkan secret dari source code, image, dan laporan.
2. Memberikan secret saat runtime serta menunjukkan rotasi key latihan.
3. Membatasi hak container dan memahami pembatasan hak workflow.
4. Menghasilkan SBOM untuk image tertentu dan menautkannya ke bukti build.
5. Mengubah hasil pemindaian menjadi keputusan PASS, BLOCK, atau ERROR yang dapat dijelaskan.

## 2. Kasus pembuka

Aplikasi berjalan, seluruh transaksi smoke test lulus, dan image production identik dengan kandidat staging. Namun, pemeriksaan menemukan API key di repository, container memiliki akses tulis yang tidak diperlukan, dan base image memuat komponen dengan kerentanan HIGH.

Keberhasilan fungsi belum menjawab persoalan tersebut. Tim memerlukan pemeriksaan keamanan tersendiri. Mahasiswa mendiskusikan bukti yang diperlukan sebelum menyetujui promosi, bukan sekadar menambahkan label “aman” pada release.

## 3. Secrets dan konfigurasi biasa

| Data | Kategori | Penyediaan yang sesuai |
|---|---|---|
| `APP_ENV=staging` | Konfigurasi biasa | Environment variable atau config file |
| Port layanan | Konfigurasi biasa | Compose/config runtime |
| Password database | Secret | Secret manager atau mekanisme runtime yang terlindungi |
| API key | Secret | Diberikan hanya kepada layanan/job yang memerlukan |
| Private key SSH | Secret | Penyimpanan terlindungi, akses dan penggunaan terbatas |

GitHub **Secrets** merupakan contoh penyimpanan credential untuk workflow. GitHub **Variables** ditujukan bagi konfigurasi biasa. Menyimpan password pada GitHub Secrets tidak otomatis menyediakan password itu kepada aplikasi yang berjalan di server lain. Deployment harus menyalurkannya dengan benar atau aplikasi mengambilnya dari secret manager.

Contoh layanan pengelolaan secret adalah HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, dan Google Secret Manager. Pemilihan produk mengikuti infrastruktur. Untuk kelas ini, cukup pahami pemisahan penyimpanan, pemberian akses, pemakaian, dan rotasi; tidak perlu membuka akun cloud tambahan.

Pada Compose lokal, secret dapat dipasang sebagai file di `/run/secrets/...` dan diberikan kepada service yang disebutkan. File sumber tetap berada pada host. Ini mekanisme injeksi runtime, bukan jaminan bahwa file sumber dienkripsi atau telah menjadi secret manager terpusat.

### Alur pemakaian dan rotasi

1. Buat key latihan di host, di luar Git dan build context.
2. Mount key hanya ke container yang membutuhkan.
3. Aplikasi membaca file saat mulai berjalan, tanpa mencetak nilainya.
4. Untuk rotasi latihan, ganti key dan buat ulang container agar aplikasi memuat nilai baru.
5. Buktikan key lama ditolak dan key baru diterima.

Praktikum memakai API key untuk endpoint `/admin/check`. Key bukan password database dan tidak membuka layanan eksternal. Key baru tetap harus dijaga karena dipakai untuk autentikasi layanan latihan. Mekanisme single-key ini dapat menimbulkan jeda saat rotasi; sistem nyata dapat memerlukan masa transisi serta prosedur pencabutan credential.

Jika credential nyata terlanjur masuk Git, tindakan utamanya adalah mencabut/mengganti credential tersebut. Menghapus file pada commit berikutnya tidak membatalkan credential dan tidak otomatis membersihkan riwayat.

## 4. Least privilege

Least privilege berarti memberikan hak minimum yang dibutuhkan untuk tugas tertentu.

| Lapisan | Kontrol latihan | Bukti yang diperiksa |
|---|---|---|
| Identitas proses | User `10001:10001` | UID proses container |
| Filesystem | Root filesystem read-only | Konfigurasi inspect dan hasil probe tulis |
| Kernel capabilities | `cap_drop: [ALL]` | HostConfig container |
| Peningkatan hak | `no-new-privileges:true` | SecurityOpt container |
| Akses tulis sementara | tmpfs `/tmp` terbatas | Probe tulis `/tmp` berhasil |
| Jaringan | Port hanya pada loopback host | Mapping `127.0.0.1:8083` |
| Secret | Mount hanya ke service app | Akses ditolak tanpa key |

Container minggu 10 sudah memakai user non-root. Minggu 11 mempertahankannya dan menambah pembatasan lain; jangan mengklaim bahwa baseline minggu 10 selalu berjalan sebagai root.

Pembatasan ini mengurangi kemampuan proses jika aplikasi bermasalah, tetapi tidak menghilangkan bug atau seluruh kemungkinan eksploitasi. Read-only root filesystem juga berbeda dari “semua lokasi tidak dapat ditulis”: `/tmp` adalah pengecualian yang sengaja diberikan. Status mount read-only diperiksa lewat Docker inspect; probe tulis memberi bukti perilaku tambahan.

### Hak workflow

Untuk job yang hanya membaca source dan menjalankan test, contoh fragmen GitHub Actions adalah:

```yaml
permissions:
  contents: read
```

Fragmen tersebut bukan workflow lengkap. Job publish package memerlukan hak lain yang sesuai. Berikan hak pada job yang memerlukan, bukan `write-all` untuk seluruh pipeline. Hindari memberikan secret production kepada semua job test. Masking log membantu mengurangi paparan, tetapi tidak membenarkan pencetakan secret.

## 5. Software Bill of Materials

**SBOM** adalah inventaris komponen software yang teridentifikasi pada artifact. Informasi yang dapat tersedia mencakup nama komponen, versi, identifier seperti purl, serta hubungan dependensi. Format yang umum adalah CycloneDX dan SPDX.

Aplikasi praktikum tidak memasang dependency pip tambahan, tetapi image tetap membawa interpreter Python, paket sistem operasi, dan library dari base image. Karena itu, “tidak ada requirements.txt” tidak berarti “tidak ada komponen yang perlu diperiksa”. Kelengkapan SBOM bergantung pada target dan kemampuan alat mendeteksi paket.

Bedakan tiga bukti berikut:

| Bukti | Pertanyaan yang dijawab |
|---|---|
| Identitas image/digest | Kandidat mana yang dimaksud? |
| SBOM | Komponen apa yang teridentifikasi pada kandidat itu? |
| Laporan vulnerability | Komponen mana yang cocok dengan kerentanan yang diketahui scanner? |

SBOM bukan sertifikat bebas kerentanan. SBOM juga bukan tanda tangan pembuat. Digest menjaga identitas konten terhadap pembanding; kepercayaan terhadap pembuat memerlukan bukti asal dan kontrol lain. Penandatanganan/attestation dibahas sebagai pengayaan konsep, bukan tugas memasang sistem signing pada pertemuan ini.

## 6. Pemindaian dan pembacaan temuan

Praktikum memakai Trivy untuk menghasilkan SBOM dan laporan kerentanan dari arsip image yang sama. Scanner dijalankan pada versi yang dipilih, lalu referensi digest image scanner dicatat. Database vulnerability tetap berubah sehingga jumlah temuan dapat berbeda antartanggal.

Untuk setiap temuan, baca:

- **Vulnerability ID:** identitas advisori/CVE bila tersedia.
- **Package dan InstalledVersion:** komponen yang terpasang.
- **Severity:** tingkat keparahan yang dilaporkan sumber data scanner.
- **FixedVersion:** versi perbaikan bila diketahui; nilai kosong tidak berarti aman.
- **Target:** lokasi atau jenis paket yang dipindai.

Jumlah entri temuan dapat berbeda dari jumlah CVE unik karena satu advisori dapat muncul pada beberapa paket/target. Tingkat keparahan bukan satu-satunya dasar analisis risiko: pertimbangkan keterpaparan layanan, penggunaan komponen, versi perbaikan, dan kontrol yang ada. Pengecualian memerlukan alasan serta penanggung jawab, bukan menghapus temuan agar laporan tampak hijau.

## 7. Policy sederhana untuk kelas

Kebijakan latihan yang digunakan starter:

| Kondisi | Keputusan | Exit status |
|---|---|---:|
| Scan lengkap dan tidak ada HIGH/CRITICAL | PASS untuk policy ini | 0 |
| Ada HIGH atau CRITICAL, termasuk yang belum memiliki fix | BLOCK promosi | 1 |
| Scan gagal/tidak lengkap, schema tidak dikenali, atau bukti berubah | ERROR, promosi belum boleh disetujui | 2 |

LOW, MEDIUM dan UNKNOWN tetap dicatat untuk review. PASS hanya menyatakan tidak ada pelanggaran terhadap policy HIGH/CRITICAL pada cakupan scan yang lengkap; ia tidak menjamin aplikasi aman dari seluruh ancaman.

Trivy secara default dapat mengembalikan exit 0 walaupun menemukan masalah. Starter memisahkan pengumpulan laporan dari evaluasi policy: proses scan menulis report, kemudian `policy.py` atau `security_lab.py gate` menentukan keputusan. Jangan mengartikan exit 0 dari proses pengumpulan report sebagai izin promosi.

## 8. Hubungan dengan pipeline rilis

Urutan yang dituju adalah test fungsi, build kandidat, pemeriksaan security, keputusan policy, lalu publish/promosi yang dikendalikan. Jika perbaikan mengubah image, kandidat baru memerlukan SBOM, scan, dan validasi fungsional yang sesuai. Laporan lama tidak otomatis berlaku untuk image baru.

Praktikum minggu 11 memakai environment lokal khusus untuk menguji kontrol keamanan. Starter tidak menghubungkan gate secara otomatis ke script promosi production minggu 10. Integrasi pipeline harus menjadikan exit status gate sebagai prasyarat, sehingga BLOCK maupun ERROR menghentikan promosi. Menampilkan laporan tanpa memakai hasilnya sebagai prasyarat belum membentuk security gate.

Pemindaian wajib praktikum ini berfokus pada vulnerability komponen image. Ia tidak mencakup audit menyeluruh source, deteksi semua secret, pengujian penetrasi, atau verifikasi semua konfigurasi host. Review secret dan hardening dikerjakan sebagai bukti terpisah.

## 9. Rencana kelas 150 menit

| Kegiatan | Menit |
|---|---:|
| Kasus pembuka dan kaitan minggu 10 | 10 |
| Konsep secrets, least privilege, SBOM dan gate | 25 |
| Demo dosen | 15 |
| Praktikum A: secret, hardening dan rotasi | 30 |
| Praktikum B: SBOM dan pemindaian | 30 |
| Praktikum C: policy dan keputusan temuan | 20 |
| Review bukti | 10 |
| Exit ticket | 10 |
| **Total** | **150** |

Unduhan Docker/base image/scanner dan database scanner sebaiknya disiapkan sebelum kelas. Langkah rinci, hasil yang diharapkan, serta rubrik ada di `Panduan_Praktikum_SDI_Minggu_11.md`.

## 10. Pertanyaan diskusi

1. Mengapa key yang disimpan di GitHub Secrets belum tentu tersedia pada aplikasi di server production?
2. Mengapa aplikasi masih dapat bekerja ketika root filesystem dibuat read-only?
3. Mengapa image tanpa tambahan paket pip tetap memiliki SBOM?
4. Apa keputusan jika HIGH belum memiliki FixedVersion?
5. Mengapa scan yang gagal tidak dapat dilaporkan sebagai nol kerentanan?
6. Jika base image diperbarui, bukti apa yang perlu dibuat ulang?

Minggu 12 sesuai RPS melanjutkan observability: logging, metrics, tracing, alerting dan incident drill.

## Referensi

Dokumentasi diperiksa 13 November 2026.

- RPS kelas SDI TI247010, tabel minggu 10–12.
- Materi kelas: `Materi_dan_Praktikum_SDI_Minggu_10.md`.
- Docker Compose secrets: https://docs.docker.com/compose/how-tos/use-secrets/
- Docker Compose services: https://docs.docker.com/reference/compose-file/services/
- GitHub Actions secrets: https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets
- GitHub workflow permissions: https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions
- Trivy SBOM: https://trivy.dev/docs/latest/supply-chain/sbom/
- Trivy scanner dan exit code: https://trivy.dev/docs/latest/configuration/others/
- Trivy release yang dipilih untuk contoh: https://github.com/aquasecurity/trivy/releases/tag/v0.76.2
