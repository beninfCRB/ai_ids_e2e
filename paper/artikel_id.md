---
title: "Sistem Keamanan AI End-to-End: Pipeline Deteksi-lalu-Respons Lima Lapisan yang Dapat Dijelaskan dengan Otomasi SOAR Human-in-the-Loop"
subtitle: "Tugas 4 Kelompok — PJ065 Cyber Security, Magister Informatika (PJJ)"
author:
  - "Beni Nurfauzi — Magister Informatika (PJJ)"
  - "Anggota 2 — Magister Informatika (PJJ)"
  - "Anggota 3 — Magister Informatika (PJJ)"
date: "2025"
lang: id-ID
numbersections: false
linkcolor: black
urlcolor: black
geometry: margin=2.5cm
fontsize: 11pt
papersize: a4
header-includes: |
  \usepackage{booktabs}
  \usepackage{longtable}
  \usepackage{array}
  \usepackage{xcolor}
  \usepackage{fvextra}
  \DefineVerbatimEnvironment{Highlighting}{Verbatim}{breaklines,breakanywhere,commandchars=\\\{\}}
---

**Abstrak** — Pusat operasi keamanan (SOC) bergulat dengan tiga masalah sekaligus: alert yang
membengkak, model yang keputusannya sulit diaudit, dan playbook respons yang hitam-putih — manual
sepenuhnya atau otomatis sepenuhnya. Artikel ini melaporkan rancangan, implementasi, dan pengukuran
sistem keamanan AI end-to-end yang menutup siklus dari pengumpulan paket sampai isolasi yang bisa
dikembalikan. Prototipe dibagi lima lapisan: pengumpulan data, ingestion dan ekstraksi fitur, mesin
inferensi AI, korelasi SIEM, dan mesin respons SOAR bertingkat dengan gerbang persetujuan manusia.
Lapisan 3 memakai ansambel gradient-boosting pada 2.520.751 flow CICIDS2017; setiap alert membawa
penjelasan oklusi dan pemetaan MITRE ATT&CK. Pada data uji tersisih model mencapai F1 0,9990 dengan
FPR 0,18% (F1 0,9958 dan FPR 0,16% pada prevalensi alami). Penskroran satu flow bermedian 2,75 ms,
dan pada simulasi empat keluarga serangan MTTD 0,25 detik dengan MTTR 0,5 detik. Kami membahas
tata kelola UU PDP No. 27/2022 serta keterbatasan pada satu dataset sintetis, dan membuka seluruh
kode maupun skrip pengukuran agar setiap angka dapat direproduksi.

**Kata kunci:** deteksi intrusi, explainable AI, SOAR, operasi keamanan, human-in-the-loop, MITRE
ATT&CK, gradient boosting, respons insiden


# I. Pendahuluan

## Latar Belakang

Riset deteksi intrusi modern hampir selalu melaporkan akurasi klasifikasi yang sangat tinggi pada
dataset benchmark. Masalahnya, mayoritas berhenti di klasifier. Detektor yang mengeluarkan skor
belum bisa disebut sistem keamanan. Skor itu harus diambil dulu dari trafik nyata, dinormalkan ke
skema yang stabil, dilengkapi penjelasan yang bisa diperiksa analis, dikorelasikan dengan sinyal lain
supaya naik menjadi insiden, lalu baru ditindaklanjuti dengan respons yang bisa dikembalikan dan
diaudit. Setiap langkah punya mode kegagalannya sendiri.

Model yang dilatih pada data tidak seimbang bisa diam-diam menghabiskan semua prediksi ke kelas
mayoritas. Fitur yang dihitung berbeda antara saat pelatihan dan saat serving perlahan menurunkan
akurasi tanpa error. Skor "0,97" tanpa penjelasan tidak memberi analis dasar apa pun untuk
mengizinkan isolasi. Dan playbook yang otomatis memblokir IP hanya karena satu alert bisa diubah
attacker menjadi senjata *denial-of-service* dengan memalsukan alamat sumber yang dipercaya.

Artikel ini menjembatani jarak antara detektor dan sistem. Kami membangun prototipe keamanan AI
end-to-end berbasis open source yang menjalankan lima lapisan — pengumpulan, ingestion, inferensi AI,
korelasi SIEM, dan respons SOAR — lalu mengukurnya, bukan sekadar mengklaim. Kontribusinya lima:

1. Arsitektur lima lapisan dan skema alert JSON yang membawa, dalam satu dokumen, skor, tingkat
   keparahan, konteks sumber/tujuan, pemetaan MITRE ATT&CK, dan penjelasan per fitur.
2. Model pohon gradient-boosting yang dilatih pada korpus CICIDS2017 penuh (2.520.751 flow, 52
   fitur), dengan ambang yang dipilih untuk membatasi laju positif palsu, diekspor ke ONNX, dan
   dilayani oleh layanan inferensi FastAPI.
3. Penjelas oklusi yang dibatching, yang menurunkan biaya penjelasan per flow dari sekitar 150 ms
   (satu panggilan `predict_proba` untuk setiap perturbasi fitur) menjadi 0,54 ms (52 perturbasi
   dalam satu panggilan tervektorisasi).
4. Playbook SOAR dengan tangga respons bertingkat, gerbang persetujuan manusia, penjaga daftar
   putih, isolasi berbatas TTL, dan jejak audit *append-only*; setiap tahap benar-benar dijalankan
   dan teramati pada run validasi.
5. Protokol evaluasi empat tahap (baseline, red teaming, validasi, tuning) yang melaporkan
   Precision, Recall, F1, FPR, MTTD, dan MTTR, dengan repositori dan berkas pengukuran mentah
   dirilis bersama artikel.

## Rumusan Masalah

Dari kesenjangan di atas, tugas ini dijawab lewat tiga pertanyaan penelitian:

1. Bagaimana merancang arsitektur lima lapisan yang menyambungkan pengumpulan trafik, inferensi AI,
   korelasi SIEM, dan respons SOAR dalam satu alur yang dapat dijalankan pada laboratorium
   terisolasi berbasis container?
2. Seberapa baik model gradient-boosting yang dilatih pada CICIDS2017 bekerja pada prevalensi kelas
   alami, dan apakah penjelasan oklusi per flow cukup untuk mendukung keputusan analis?
3. Apakah tangga respons bertingkat dengan gerbang persetujuan manusia, penjaga daftar putih, dan
   isolasi berbatas TTL dapat memenuhi target MTTD dan MTTR tanpa melanggar tata kelola data
   pribadi menurut UU PDP No. 27/2022?

Tujuan tugas ini adalah menghadirkan prototipe end-to-end yang terukur, membuktikan tiap lapisan
benar-benar berjalan bersama, dan melaporkan hasilnya secara jujur — termasuk keterbatasannya.

## Ruang Lingkup

Ruang lingkup dibatasi pada trafik jaringan berbasis flow dari dataset CICIDS2017, empat keluarga
serangan yang disimulasikan (brute force, port scanning, DoS, dan DDoS), serta respons pada lapisan
jaringan (peringatan, eskalasi ke analis, dan pemblokiran IP yang dapat dikembalikan). Penanganan
pada host, deteksi berbasis payload, dan fase eradication–recovery tidak termasuk. Pengujian evasion
seperti slow-rate atau low-and-slow attack juga berada di luar lingkup dan diakui sebagai
keterbatasan.

Sisa artikel ini disusun sebagai berikut. Bagian II meninjau karya terkait lalu merinci arsitektur
dan antarmukanya. Bagian III menjelaskan metodologi dan protokol pengujian. Bagian IV melaporkan
hasil pengukuran dan pembahasannya, termasuk tata kelola dan keterbatasan. Bagian V menutup dengan
kesimpulan.

# II. Tinjauan Pustaka dan Arsitektur Sistem

## Karya Terkait

Sistem deteksi intrusi lazim dikelompokkan menurut mekanisme deteksinya (signature versus anomali)
dan menurut posisinya (host versus jaringan) [@coates2022survey]. Detektor berbasis machine learning
mendominasi literatur belakangan karena generalisasinya melampaui signature yang ditulis tangan,
dan korpus CICIDS2017 [@sharafaldin2018cicids] sudah menjadi benchmark de facto. Dataset ini
menyediakan trafik berlabel untuk tujuh keluarga serangan (DoS, DDoS, port scanning, brute force,
web attack, bot, dan infiltration) yang direkam selama lima hari pada testbed yang cukup realistis.

Maseer dkk. [@maseer2021benchmarking] membandingkan detektor berbasis anomali pada dataset tersebut
dan menemukan bahwa ansambel pohon konsisten mengungguli metode berbasis jarak maupun densitas.
Temuan keduanya sama penting: hasil sangat bergantung pada preprocessing dan pada cara data
dipecah. Peringatan inilah yang membuat kami memisahkan evaluasi "resampled" dan "prevalensi alami"
di Bagian IV.

Pohon keputusan gradient-boosted [@chen2016xgboost] dan implementasi berbasis histogram di
scikit-learn [@pedregosa2011sklearn] adalah pilihan pragmatis untuk deteksi tingkat flow. Keduanya
menangani fitur tabular berskala campur, dilatih dalam hitungan detik, dan menyediakan atribusi
fitur. Kesulitannya: atribusi harus dihitung saat serving. SHAP [@lundberg2017shap] memberi kerangka
aditif yang solid untuk menjelaskan model pohon, sedangkan Arreche dkk. [@arreche2024xaiids] menyoroti
bahwa sebagian besar sistem X-IDN masih memperlakukan XAI sebagai tempelan pasca-fakta alih-alih
bagian dari kontrak layanan. Al dan Sagiroglu [@al2025xai] menemukan hal serupa pada literatur IDS:
dorongan untuk menjelaskan datang dari kebutuhan operasional (mengapa alert ini, mengapa sekarang),
bukan dari metrik faithfulness teoretis semata. Karena itu penjelasan pada Lapisan 3 kami rancang
sebagai bagian dari skema alert, bukan fitur tambahan.

## Batas antara Deteksi dan Respons

Literatur SOAR dan respons otomatis bergerak dari playbook manual yang direkam [@kinyua2021soar]
menuju orkestrasi otomatis yang diawasi. Kinyua dan Awuah mencatat tiga risiko utama otomasi
penuh: aksi terkunci pada satu sinyal, tidak ada jejak keputusan, dan tidak ada jalan kembali.
Ismail dkk. [@ismail2025soar] menambahkan bahwa otomasi tanpa gerbang manusia memindahkan risiko
dari keterlambatan respons ke kesalahan respons. Kedua temuan itu langsung membentuk desain
Lapisan 5: tangga bertingkat, persetujuan manusia sebelum isolasi, daftar putih, dan rollback
ber-TTL.

Dari kerangka operasional, NIST SP 800-61 Rev. 2 [@nist80061] menyediakan siklus respons insiden
(preparation, detection & analysis, containment, eradication, recovery, post-incident activity).
Prototipe ini cocok dengan siklus tersebut pada bagian detection sampai containment; bagian
eradication dan recovery kami perlakukan sebagai ruang lingkup yang belum diimplementasikan. MITRE
ATT&CK [@mitreattack] dipakai untuk lapisan taktik yang membuat alert bisa dibaca analis tanpa
harus memahami nama fitur.

## Arsitektur Lima Lapisan

![Sistem keamanan AI lima lapisan end-to-end. Setiap lapisan punya kontrak data yang eksplisit; panah menunjukkan aliran data/aliran kontrol.](figures/fig1_architecture.png){width=92%}

Gambar 1 merangkum arsitektur. Lima lapisan, masing-masing dengan kontrak yang bisa diuji terpisah.

**Lapisan 1 — Pengumpulan.** Sumber sumber data ada dua: *replay* korpus CICIDS2017 (tanpa
privilege, dipakai untuk reproduksi dan pengujian) atau *tail* `conn.log` Zeek untuk trafik hidup.
Antarmuka `send_flow(flow_dict) -> None` sengaja dijaga minimal agar sumber lain (sFlow, NetFlow,
Suricata EVE) bisa ditambahkan tanpa menyentuh lapisan di atasnya.

**Lapisan 2 — Ingestion.** Lapisan 2 mengubah flow mentah menjadi vektor fitur 52 dimensi yang
dipakai bersama oleh pelatihan dan serving. Kontraknya adalah `FEATURES` (daftar 52 nama fitur
dalam urutan tetap), kolom label `Attack Type`, dan fungsi `clean_frame()` yang mengubah tipe,
mengganti tak hingga menjadi NaN, dan menolak baris yang kehilangan fitur. Urutan kolom adalah
bagian dari kontrak: memindahkan satu kolom saja sudah cukup merusak model.

**Lapisan 3 — Mesin inferensi AI.** Ini lapisan terberat. Model (HistGradientBoostingClassifier)
dilatih dan diekspor ke ONNX; layanan FastAPI (`app.py`) memuat model secara *lazy* pada request
pertama dan menerima vektor fitur 52 dimensi. Untuk setiap flow ia mengembalikan skor probabilitas,
label biner pada ambang 0,5, penjelasan oklusi, pemetaan MITRE, dan waktu latensi. Penjelasan
dihitung dengan oklusi karena murah, deterministik, dan tidak bergantung pada jenis model. Untuk
setiap flow, kelima puluh dua fitur diperturbasi ke median latihan dan kontribusinya didefinisikan
sebagai penurunan skor. Lima fitur teratas dikirim bersama alert.

**Lapisan 4 — Korelasi SIEM.** Korelator menerapkan jendela geser 60 detik. Alert dikelompokkan per
alamat sumber; aturan api dipicu ketika sebuah alamat menembus ambang `alert_threshold` (5 alert) atau
ketika suatu teknik MITRE muncul `technique_threshold` (2) kali. Insiden diberi identitas
`INC-XXXX` dan membawa himpunan alert, pertama/terakhir terlihat, dan skor maksimum. Skor insiden
adalah skor tertinggi di dalamnya (konservatif).

**Lapisan 5 — Respons SOAR.** Playbook adalah fungsi dari insiden ke urutan aksi, dengan tiga
mekanisme pengaman (bagian 3.6).


## Skema Alert dan Kontrak

Alert adalah satuan pertukaran antara Lapisan 3 dan Lapisan 4. Listing 1 memperlihatkan alert nyata
yang dihasilkan pipeline (dipotong untuk ruang). Field `latency_ms` adalah operasi pengamat bug:
bila latensi membengkak, bukan modelnya yang salah.
```json
{"alert_id": "AIIDS-DEMO-000001", "ts": 1730000000.0, "src_ip": "203.0.113.20",
 "score": 0.9999, "label": "attack",
 "mitre": {"technique_id": "T1110", "technique": "Brute Force",
           "tactic": "Credential Access"},
 "xai": {"method": "occlusion",
         "top_features": [{"feature": "Init_Win_bytes_backward",
                           "value": 247.0, "contribution": 0.1219}]},
 "latency_ms": 9.84}
```

: JSON alert yang dihasilkan Lapisan 3.

## Tumpukan Teknologi dan Desain Latensi

| Kebutuhan | Komponen |
|---|---|
| Deteksi | scikit-learn 1.9 `HistGradientBoostingClassifier`; ekspor ONNX lewat skl2onnx |
| Serving | FastAPI + Uvicorn (satu worker, muat model lazy) |
| Skema | Modul Python `schema.py`; JSON Schema v1.0 untuk alert |
| Korelasi | Korelator jendela geser 60 detik buatan sendiri (SIEM) |
| Respons | Mesin SOAR dengan tangga bertingkat, gerbang HITL, rollback TTL |
| Transport | HTTP (requests/httpx) antar lapisan L2–L5; spool JSONL untuk bukti |
| Pengemasan | Docker (python:3.12-slim) + docker-compose empat service |
| Reproduktifitas | `requirements.txt` dipin; skrip untuk latih, benchmark, simulasi, gambar |

: Tumpukan teknologi dan peran tiap komponen.

Ada dua keputusan latensi yang paling menentukan. Pertama, penskoran dibuat tervektorisasi:
`/predict_batch` menerima matriks dan mengembalikan vektor skor dalam satu panggilan
`predict_proba`. Kedua, penjelas dibuat tervektorisasi sekaligus dibatching. Loop oklusi naif
melakukan 52 panggilan `predict_proba` per flow — terukur sekitar 150 ms per flow, tidak masuk akal
bila satu burst menghasilkan ribuan alert. `_occlusion_batch` membangun blok 52 × n berisi salinan
ternormalisasi dari semua n flow dalam batch, lalu mengeluarkan satu panggilan `predict_proba` pada
blok bertumpuk itu; biaya terukur turun menjadi 0,54 ms per flow untuk batch 200 dan 10,29 ms untuk
jalur satu-flow penuh (skor + penjelasan + pemetaan MITRE). Throughput ditentukan ukuran batch, bukan
modelnya.

## Topologi Deployment

Berkas compose mendefinisikan empat service pada jaringan bridge privat `aiids-net`: `layer3-ai`
(port 8000, dengan healthcheck), `pipeline` (orkestrator stream Lapisan 1/2/4/5 yang memanggil
Lapisan 3 lewat HTTP), `layer4-siem`, dan `layer5-soar`. Container berbagi direktori `results/`
yang di-mount agar jejak bukti (alert, insiden, audit log) bertahan setelah proses selesai. Lapisan
1 juga mendukung sumber *replay* (tanpa privilege) dan sumber tangkap langsung; hanya sumber
langsung yang membutuhkan `NET_RAW`.

Untuk rencana deployment di server, topologi ini cocok dengan platform seperti Coolify: satu
repository menjadi sumber empat service Compose, Let's Encrypt menangani TLS di depan, dan hanya
`layer3-ai` yang perlu diekspos ke publik. Kami membahas penyesuaian yang diperlukan pada bagian rencana deployment di akhir artikel.

# III. Metodologi

## Dataset dan Preprocessing

Kami memakai rilis CICIDS2017 yang sudah dibersihkan dan diproses (Kaggle:
`ericanacletoribeiro/cicids2017-cleaned-and-preprocessed`), 717 MB, 2.520.751 baris dan 53 kolom
(52 fitur plus `Attack Type`). Sebaran labelnya 2.095.057 flow normal berbanding 425.694 serangan
(laju serangan 16,89%): DoS 193.745, DDoS 128.014, port scanning 90.694, brute force 9.150, web
attack 2.143, dan bot 1.948. Korpus tersusun kronologis dan keluarga yang langka tersebar di
sepanjang berkas, sehingga pengambilan sampel harus membaca seluruh berkas, bukan hanya awalnya.

Preprocessing mengikuti Lapisan 2: pemaksaan tipe, ±∞ → NaN, membuang baris dengan fitur hilang,
matriks float32 52 kolom kanonik. Tidak ada penskalaan karena ansambel pohon invarian terhadap
penyekalaan monoton; ini sekaligus menghapus satu kelas *train/serve skew*.

**Pemisahan data.** Kami melaporkan dua evaluasi karena keduanya menjawab pertanyaan berbeda.
(i) Split *resampled* adalah hold-out berstrata dengan kelas serangan di-oversample agar setiap
keluarga terwakili (support uji 63.311, laju serangan 52,61%). Ini konvensi umum literatur IDS dan
membuat recall kelas langka terukur. (ii) Hold-out *prevalensi alami* mempertahankan laju serangan
16,93% yang sebenarnya (120.000 flow) dan merupakan satu-satunya perkiraan jujur atas beban positif
palsu yang benar-benar akan dilihat SOC.

## Model, Pemilihan Ambang, dan Deployment

Empat model dilatih pada split resampled: regresi logistik (baseline linier), decision tree, random
forest, dan pengklasifikasi histogram gradient boosting. Hiperparameter model yang diajukan
dikunci (1.000 iterasi, learning rate 0,06, 63 daun), sehingga perbandingannya adalah perbandingan
baseline, bukan tuning lawan tuning.

Ambang default adalah 0,5. Kami menyapu ambang dan memilih nilai terkecil yang memenuhi FPR ≤ 0,5%
pada slice validasi, lalu melaporkan kedua titik: ambang default 0,5 dan titik tuning
(t = 0,027985). Kami melaporkan keduanya karena menaikkan recall ke 0,9999 dengan mengorbankan
precision 0,9984 → 0,9956; mana yang benar keputusan operasional, bukan keputusan angka, dan itulah
sebabnya paper ini melaporkan kedua titik operasi.

Model yang cocok, urutan fitur, dan ambangnya disimpan sebagai satu artefak
(`artifacts/model.pkl`) dan diekspor ke `artifacts/model.onnx` untuk deployment berbahasa-agnostik.
Layanan FastAPI memuatnya *lazy* pada request pertama, sehingga container bisa sehat sebelum model
benar-benar dimuat ke memori.

## Explainability

Dua penjelasan dihasilkan. *Global importance* memakai permutation importance (akurasi turun pada
20% hold-out, tiga pengulangan), yang murah, model-agnostik, dan dekat dengan bahasa analis.
*Local* (per-alert) explanation memakai oklusi: masing-masing dari 52 fitur diganti median
pelatihan, skor aliran diulang, dan kontribusinya adalah penurunan skor. Lima fitur teratas, dengan
nilai aslinya, dilampirkan ke alert.

## Pemetaan MITRE ATT&CK

Pemetaan berbasis aturan pada keluarga yang diprediksi plus fakta pendukung yang terlihat pada flow
(port tujuan, jumlah paket, ukuran header). Tujuannya memberi SOC kosakata bersama untuk triase dan
pelaporan [@mitreattack], bukan untuk mengklaim klasifikasi teknik yang presisi.

| Keluarga | Teknik | Taktik |
|---|---|---|
| Web Attacks | T1190 Exploit Public-Facing Application | Initial Access |
| Brute Force | T1110 Brute Force | Credential Access |
| DoS / DDoS | T1498 Network Denial of Service | Impact |
| Port Scanning | T1046 Network Service Discovery | Discovery |
| Bots | T1071 Application Layer Protocol | Command and Control |

: Pemetaan keluarga-teknik yang dipakai Lapisan 3.

## Playbook SOAR: Respons Bertingkat dengan HITL

Playbook adalah fungsi dari insiden ke urutan aksi, dengan tiga mekanisme pengaman.

**Tangga bertingkat.** Stage 0 (*observe*) mencatat semua alert. Stage 1 (*notify*) mengeskalasi ke
analis ketika skor ≥ t1 = 0,70. Stage 2 (*contain*) mengusulkan `block_ip` ketika skor ≥ t2 = 0,90.

**Gerbang human-in-the-loop.** Setiap aksi isolasi dibuat berstatus `pending_approval` dan tidak
dieksekusi sampai analis menyetujuinya (`hitl_cli.py`). Gerbang ini tidak opsional dan tidak bisa
dilewati oleh skor tinggi; skor sempurna hanya berarti usulan diajukan.

**Penjaga.** Daftar putih (default `10.0.0.1`) memintas tangga: sumber yang ada di daftar putih
dicatat lalu dilewati, tidak pernah diblokir. Isolasi dibatasi TTL (3.600 detik) dan sebuah job
rollback mencabut blokir; rollback itu sendiri adalah aksi yang diaudit.

![Tangga respons bertingkat. Isolasi selalu dilewatkan gerbang persetujuan manusia; daftar putih memintas tangga; isolasi dibatasi TTL sehingga rollback selalu mungkin.](figures/fig6_response_ladder.png){width=88%}

## Protokol Pengujian

Kami memakai empat tahap, sesuai panduan tugas.

**Tahap 1 — Baseline.** Melatih keempat model pada split resampled dan membandingkan Precision,
Recall, F1, FPR, ROC-AUC, waktu latih, serta latensi per flow.

**Tahap 2 — Red teaming.** Simulasi serangan berjadwal menjalankan empat keluarga terhadap pipeline
yang hidup dari `203.0.113.10/.20/.30/.40`. Simulasi memakai jam virtual dengan mikrobatch 0,25
detik agar MTTD dan MTTR terukur, bukan diasumsikan. Dua kondisi lawan disuntikkan: sumber yang
ada di daftar putih yang *tidak boleh* diblokir, dan jeda tinjauan pakar domain yang harus muncul
di audit log sebelum isolasi dieksekusi.

**Tahap 3 — Validasi.** Simulasi memeriksa lima properti: daftar putih dilewati, rollback
dieksekusi dan IP tidak ada di himpunan terblokir sesudahnya, minimal satu tinjauan HITL dengan
latensi terukur, kelima tahap dieksekusi, dan tidak ada persetujuan tersisa di akhir.

**Tahap 4 — Tuning.** Sapuan ambang dan pemilihan titik operasi yang dijelaskan di atas; ditambah
benchmark latensi jalur satu-flow dan batch, serta aliran hidup 5.000 flow melalui layanan HTTP.

Di luar empat tahap itu tidak ada uji evasion (*slow-rate*, *low-and-slow*, atau upaya membalik
atribusi penjelasan). Rencana pengujian semacam itu kami cantumkan pada subbagian keterbatasan dan
rencana lanjutan, bukan sebagai klaim hasil.

# IV. Hasil dan Pembahasan

## Kinerja Deteksi

| Model | Prec. | Rec. | F1 | FPR | AUC | Lat. (ms) |
|---|---|---|---|---|---|---|
| Logistic Reg. | 0,9213 | 0,9684 | 0,9443 | 0,09180 | 0,9804 | <0,001 |
| Decision Tree | 0,9957 | 0,9988 | 0,9972 | 0,00483 | 0,9977 | <0,001 |
| Random Forest | 0,9986 | 0,9986 | 0,9986 | 0,00150 | 0,9997 | 0,0008 |
| **HGB** | **0,9984** | **0,9996** | **0,9990** | **0,00180** | **1,0000** | **0,0028** |
| HGB @ ambang tuning | 0,9956 | 0,9999 | 0,9977 | 0,00493 | 1,0000 | 0,0028 |

: Perbandingan baseline pada test set resampled (n = 63.311, laju serangan 52,61%). Latensi diukur per flow pada mesin yang sama.

Regresi logistik jelas tidak memadai (FPR 9,18%): permukaan serangan tidak terpisahkan linier di
ruang fitur flow. Ketiga model pohon melewati F1 0,997. Histogram gradient boosting yang kami
ajukan meraih recall terbaik (0,9996) dan F1 terbaik (0,9990) dengan FPR 0,18%, setara dengan random
forest pada FPR tetapi sekitar 2× lebih cepat dilatih dan 30× lebih murah per flow saat inferensi.

![Precision, Recall, F1, dan FPR untuk keempat baseline dan titik operasi hasil tuning.](figures/fig7_metrics_baselines.png){width=92%}

Matriks konfusi model yang diajukan pada ambang 0,5 memperlihatkan 54 positif palsu dan 13 negatif
palsu dari 63.311 flow. Asimetri ini yang diinginkan untuk detektor: kesalahan lewat tiga kali lebih
langka daripada alarm palsu, dan alarm palsu adalah hal yang memang dirancang untuk diserap tangga
bertingkat (satu alert palsu dicatat, dan jika naik eskalasi, ditinjau manusia).

![Matriks konfusi model yang diajukan pada test set resampled (t = 0,5): TN 29.946, FP 54, FN 13, TP 33.298.](figures/fig2_confusion.png){width=78%}

## Recall per Keluarga dan Jebakan Kelas Mayoritas

Tabel 3 memecah recall per keluarga. Semua keluarga serangan terdeteksi pada recall ≥ 0,9938; bot,
keluarga terkecil (487 flow uji), paling sulit pada 0,9938 (6 luput). Baris "normal" bukan recall: itu
proporsi flow normal yang ditandai model, yaitu laju positif palsu empiris 148/30.000 = 0,49% pada
ambang tuning. Angka inilah yang penting secara operasional, dan karena itulah kami melaporkan
evaluasi prevalensi alami secara terpisah.

| Keluarga | n | Terdeteksi | Recall |
|---|---|---|---|
| Bots | 487 | 484 | 0,9938 |
| Brute Force | 2.288 | 2.288 | 1,0000 |
| DDoS | 10.000 | 10.000 | 1,0000 |
| DoS | 10.000 | 10.000 | 1,0000 |
| Port Scanning | 10.000 | 10.000 | 1,0000 |
| Web Attacks | 536 | 536 | 1,0000 |
| Normal (bukan recall) | 30.000 | 148 ditandai | FPR 0,0049 |

: Deteksi per keluarga pada test set resampled pada ambang tuning (t = 0,027985).

## Evaluasi Prevalensi Alami

Tabel 4 memuat hold-out 120.000 flow dengan laju serangan alami 16,93%. Pada ambang 0,5 model
memperoleh F1 0,9958 dan FPR 0,16% (161 alarm palsu dari 99.683 flow normal, 11 serangan
terlewat). Pada ambang tuning 0,027985, recall naik ke 0,9999 tetapi alarm palsu menjadi 439 dan
FPR 0,44%; pada ambang 0,9 precision naik ke 0,9962 dengan recall 0,9976. Konversi ke beban nyata:
pada 10.000 flow normal per jam, ambang 0,5 menghasilkan sekitar 16 alert palsu per jam, sementara
ambang 0,9 menurunkannya menjadi 8 dengan biaya sekitar 0,2% serangan terlewat. Pilihan ada di
tangan operator.

| Ambang | Prec. | Rec. | F1 | FPR | FP | FN |
|---|---|---|---|---|---|---|
| 0,500 | 0,9921 | 0,9995 | 0,9958 | 0,001615 | 161 | 11 |
| 0,027985 | 0,9788 | 0,9999 | 0,9893 | 0,004404 | 439 | 2 |
| 0,900 | 0,9962 | 0,9976 | 0,9969 | 0,000782 | 78 | 48 |

: Hold-out 120.000 flow pada prevalensi alami (laju serangan 16,93%).

## Explainability

![Kepentingan fitur global (permutation importance, tiga pengulangan pada 20% hold-out).](figures/fig3_xai_global.png){width=92%}

Gambar 3 adalah tangkapan global. Fitur teratas adalah port tujuan (0,0809), flag PSH (0,0122),
ukuran jendela awal arah mundur (0,0115), panjang paket minimum arah mundur (0,0090), dan jumlah
paket maju (0,0073). Port tujuan mendominasi karena CICIDS2017 memetakan layanan ke port dengan
konsisten, dan ini adalah sinyal bahwa kualitas model sebagian bergantung pada dataset, bukan pada
pemahaman protokol.

Penjelasan lokal (Tabel 5) adalah bagian yang paling banyak kami pelajari. Untuk setiap keluarga
kami ambil satu flow, lalu catat fitur dengan kontribusi oklusi terbesar dan skor sesudah fitur itu
diganti. Yang terlihat: semakin tinggi skor flow, semakin tipis kontribusi satu fitur. Flow Bot
dengan skor 0,995 turun menjadi 0,9932 ketika jendela awal arah mundur diganti — hampir tidak
bergerak. Sebaliknya flow Port Scanning dengan skor 0,9981 turun drastis menjadi 0,5563 ketika
standar deviasi panjang paket diganti. Artinya anakronisme "penjelasan selalu informatif" tidak
berlaku: pada flow yang sangat meyakinkan, atribusi oklusi cenderung menyebar ke banyak fitur dan
satu kontribusi tunggal menjadi kecil. Sistem yang menampilkan hanya top-5 tanpa menyebut hal ini
bisa membuat analis salah menafsirkan angka.

| Keluarga | Skor | Fitur teratas | Nilai | Skor sesudah |
|---|---|---|---|---|
| Bots | 0,9950 | init_win_fwd | 237,0 | 0,9932 |
| DoS | 0,9920 | fwd_header_len | 280,0 | 0,6248 |
| Port Scanning | 0,9981 | pkt_len_std | 2,3094 | 0,5563 |
| Brute Force | 1,0000 | init_win_bwd | 247,0 | 0,1219 |
| Web Attacks | 0,9999 | fwd_header_len | 104,0 | 0,0336 |
| DDoS | 1,0000 | fwd_header_len | 80,0 | 0,0034 |

: Kontribusi oklusi top-1 per keluarga (lima fitur yang paling menurunkan skor).

## Latensi dan Throughput

![Latensi per flow (p50/p95/p99) untuk penskoran saja dan untuk alert penuh (skor + XAI + MITRE).](figures/fig4_latency.png){width=92%}

Pada 2.000 flow, penskoran satu flow bermedian 2,75 ms (p95 7,79; p99 13,08), sedangkan alert
penuh bermedian 10,29 ms (p95 17,20; p99 28,45). Penskoran batch mencapai 254.793 flow/detik
(0,0039 ms/flow), batch dengan alert 9.898 flow/detik, dan aliran end-to-end 147.378 flow/detik
(0,0068 ms/flow). Semua angka diukur pada mesin pengembangan yang sama, tanpa GPU.

| Jalur | p50 | p95 | p99 | Throughput |
|---|---|---|---|---|
| Skor satu flow | 2,75 ms | 7,79 ms | 13,08 ms | — |
| Alert penuh satu flow | 10,29 ms | 17,20 ms | 28,45 ms | — |
| Batch skor | 0,0039 ms/flow | — | — | 254.793 flow/s |
| Batch + alert | 0,101 ms/flow | — | — | 9.898 flow/s |
| Stream end-to-end | 0,0068 ms/flow | — | — | 147.378 flow/s |

: Ringkasan benchmark latensi (2.000 flow, satu pengukuran paralel, tanpa GPU).

## Red Teaming: MTTD dan MTTR

Simulasi menjalankan 3.110 event dan menghasilkan 122 alert serta 55 insiden lintas 16 alamat
sumber. Di ringkasan per keluarga, MTTD selalu 0,25 detik — persis satu mikrobatch 0,25 detik —
karena aksi pada jam virtual tercatat pada batas mikrobatch berikutnya. MTTR untuk semua keluarga
yang diizinkan adalah 0,5 detik, yang berasal dari peninjauan lalu eksekusi. Skenario port scanning
adalah kasus yang menarik: alamat `203.0.113.10` ada di daftar putih sehingga tangga berhenti di
Stage 1 dan MTTR bernilai *null*. Itu penjaga yang bekerja sebagaimana mestinya, bukan kegagalan.

| Keluarga | IP | MTTD | MTTR | Terisolasi |
|---|---|---|---|---|
| Port Scan | 203.0.113.10 | 0,25 | — | tidak (daftar putih) |
| Brute Force | 203.0.113.20 | 0,25 | 0,50 | ya |
| DoS | 203.0.113.30 | 0,25 | 0,50 | ya |
| Web Attacks | 203.0.113.40 | 0,25 | 0,50 | ya |

: Simulasi empat keluarga berjadwal: 3.110 event, 122 alert, 55 insiden.

![MTTD dan MTTR per keluarga dari simulasi berjadwal. Batang port scanning tidak muncul karena isolasi memang dilewati penjaga daftar putih.](figures/fig5_mttd_mttr.png){width=92%}

Sebelum simulasi berbasis waktu, aliran 5.000 flow melalui layanan HTTP menghasilkan 5.000 alert,
1.562 insiden dari 8 alamat sumber unik, 3.182 aksi SOAR, dan 8 IP terblokir dalam 1,34 detik
(3.728 flow/detik) — pipeline yang sama tanpa jam virtual. Rasio insiden terhadap alert (≈ 0,31)
menunjukkan korektor benar-benar mengelompokkan, bukan meneruskan alert apa adanya.

## Perilaku SOAR dan Validasi

Semua lima properti validasi lulus (Tabel 7). Penjaga daftar putih melewati `203.0.113.10`;
rollback mencabut blokir `203.0.113.20` setelah TTL; 40 tinjauan HITL tercatat dengan latensi
tinjauan bermedian 0,5 detik; setiap tahap (observe, notify, contain, guard, rollback) muncul di
jejak audit; dan tidak ada persetujuan yang tertunda di akhir run.

| Properti | Teramati |
|---|---|
| Daftar putih dilewati | `whitelist_skipped = true`; `whitelist_blocked = false` |
| Rollback dieksekusi | `unblock_ip` pada `203.0.113.20`; IP tidak ada di himpunan terblokir sesudahnya |
| Tinjauan HITL | 40 tinjauan, latensi tinjauan 0,5 s |
| Tahap dieksekusi | observe, notify, contain, guard, rollback |
| Persetujuan tersisa | 0 |
| Aksi SOAR / IP terblokir | 191 / 2 |
| Alert → insiden | 122 → 55 (16 sumber unik) |

: Properti validasi yang teramati pada run simulasi.

Listing 2 adalah kutipan audit nyata: eskalasi, persetujuan tertunda, blokir tereksekusi setelah
disetujui, lewatan daftar putih, dan rollback, semuanya untuk insiden yang sama. Inilah bukti yang
akan diminta auditor.

```text
{"incident_id":"INC-0016","src_ip":"203.0.113.20","stage":"observe",
 "action":"log_alert","status":"executed","detail":"score=1.000"}
{"incident_id":"INC-0016","src_ip":"203.0.113.20","stage":"notify",
 "action":"escalate_to_analyst","status":"executed",
 "detail":"score=1.000 >= t1=0.7"}
{"incident_id":"INC-0016","src_ip":"203.0.113.20","stage":"contain",
 "action":"block_ip","status":"pending_approval",
 "detail":"score=1.000 >= t2=0.9; awaiting analyst"}
{"incident_id":"INC-0016","src_ip":"203.0.113.20","stage":"contain",
 "action":"block_ip","status":"executed","detail":"ttl=3600, driver=dry-run"}
{"incident_id":"INC-0001","src_ip":"203.0.113.10","stage":"guard",
 "action":"whitelist_skip","status":"skipped",
 "detail":"src_ip is whitelisted; no containment"}
{"incident_id":"INC-0016","src_ip":"203.0.113.20","stage":"rollback",
 "action":"unblock_ip","status":"executed","detail":"driver=dry-run"}
```

: Kutipan jejak audit SOAR (satu insiden, ditambah job rollback).

## Dashboard SIEM

![Dashboard SIEM Lapisan 4 (aliran 5.000 flow): jumlah insiden, campuran keparahan, kejadian per sumber, dan teknik MITRE teratas.](figures/fig8_siem_dashboard.png){width=92%}

Gambar 7 adalah dashboard HTML yang dihasilkan dari aliran 5.000 flow: 1.562 insiden dari 5.000
alert lintas 8 alamat sumber, dengan jumlah per sumber, teknik MITRE teratas, dan campuran keparahan.
Dashboard ini artefak statis yang dibuat ulang oleh skrip, sehingga peninjau bisa mereproduksinya
tanpa sistem yang berjalan.

## Pembahasan

**Anggaran penjelasan adalah biaya sebenarnya.** Penskoran praktis gratis (254 ribu flow/detik);
penjelasan yang mahal (9,9 ribu flow/detik) dan penjelasan pula yang membuat ujung p99 memanjang. Ini
punya konsekuensi desain: jelaskan hanya yang perlu dieskalasi. Konfigurasi produksi akan menskorkan
semua flow secara batch, menyimpan penjelasan untuk alert Stage 1 ke atas, dan memindahkan penjelasan
keluar dari jalur request (misalnya ke worker pengayaan asinkron). Kami tidak memisahkan itu karena
skema alert tugas mensyaratkan penjelasan *inline*; kami catat sebagai optimasi pertama untuk
deployment produksi.

**Dataset adalah langit-langit, bukan lantai.** CICIDS2017 adalah satu testbed dengan pemetaan
layanan-ke-serangan yang khas, dan port tujuan sebagai fitur global dominan adalah gejala dari itu.
Model yang dilatih dengan cara ini akan kehilangan akurasi pada host dengan layanan berbeda. Ini
keterbatasan benchmark yang sudah dikenal [@maseer2021benchmarking]; evaluasi prevalensi alami kami
membatasi beban positif palsu tetapi tidak menjawab *domain shift*. Deployment memerlukan periode
shadow mode dan pelatihan ulang berkala.

**Otomasi dengan rem.** Tangga bertingkat plus gerbang HITL memberi kompromi yang bisa
dipertahankan antara MTTD dan keselamatan: mesin mengeluarkan 0,25 detik untuk mendeteksi dan
mengorelasikan, manusia mengeluarkan 0,5 detik untuk meninjau — dan pada simulasi kami latensi
tinjauan itu eksplisit, teraudit, dan (di produksi) bisa berjalan dalam hitungan menit. Biaya desain
ini adalah serangan otomatis yang cepat dapat merusak selama jendela tinjauan; mitigasinya
memerlukan aturan darurat (misalnya blokir otomatis hanya untuk signature deterministik) yang di
luar lingkup prototipe ini.

**Tata kelola.** Sistem memproses rekaman flow jaringan yang, bila digabungkan dengan data lain,
dapat dikaitkan dengan orang yang teridentifikasi, sehingga termasuk lingkup UU Perlindungan Data
Pribadi (UU PDP No. 27/2022) [@uupdp2022]. Tiga pilihan desain mengikuti dari situ. (i)
*Minimisasi*: pipeline menyimpan fitur turunan flow dan rekaman audit, bukan payload; vektor fitur
tidak punya field konten. Alamat IP pada catatan insiden dipakai apa adanya selama masa retensi,
lalu di-anonimkan dengan cara memetakan ke pengenal semu sebelum arsip jangka panjang disimpan.
(ii) *Keterauditan*: setiap aksi otomatis dicatat bersama alasannya
(Listing 2), mendukung tinjauan insiden maupun pemeriksaan retrospektif mengapa sebuah aksi
diambil. (iii) *Akuntabilitas manusia*: penjelasan XAI plus gerbang HITL menjaga manusia yang
bernama tetap berada di loop keputusan untuk setiap aksi yang memengaruhi ketersediaan.

**Keterbatasan.** (1) Evaluasi memakai satu dataset sintetis; tidak ada uji drift atau trafik nyata.
(2) Daemon Docker tidak tersedia di lingkungan pengembangan kami, sehingga berkas compose ditulis
dan divalidasi tetapi belum dieksekusi. (3) Penjelasan memakai oklusi, yang tidak faithfulness-exact
seperti SHAP dan bisa menyesatkan untuk fitur yang berkorelasi. (4) Simulasi memakai jam virtual,
sehingga MTTD/MTTR adalah angka *lower bound* dari implementasi ini, bukan hasil lapangan. (5)
`IptablesDriver` diuji hanya pada tingkat unit; produksi memerlukan verifikasi firewall nyata. (6)
Tidak ada uji evasion: serangan *slow-rate* atau *low-and-slow* yang meniru laju trafik normal belum
kami coba, sehingga klaim deteksi hanya berlaku untuk pola serangan berkecepatan penuh seperti yang
ada di CICIDS2017.

# V. Kesimpulan

Kami merancang, mengimplementasikan, dan mengukur sistem keamanan AI end-to-end yang menutup siklus
dari pengumpulan flow sampai isolasi yang bisa dikembalikan. Sistemnya lima lapisan dengan kontrak
eksplisit: vektor 52 fitur kanonik, blok penjelasan 52 fitur di dalam JSON alert berversi, abstraksi
insiden dari korektor 60 detik, dan tangga SOAR bertingkat dengan gerbang persetujuan manusia,
penjaga daftar putih, serta rollback TTL. Pada CICIDS2017 model mencapai F1 0,9990 dengan FPR 0,18%
pada test set resampled dan F1 0,9958 dengan FPR 0,16% pada prevalensi alami; pada simulasi
berjadwal MTTD 0,25 detik dan MTTR 0,5 detik sementara semua mekanisme pengaman dijalankan dan
diaudit. Pelajaran praktis utamanya adalah penjelasan, bukan klasifier, yang menjadi bagian mahal
dari pipeline — dan pelajaran ilmiahnya adalah detektor yang sangat akurat pada satu benchmark
adalah awal, bukan kesimpulan.

**Rencana Lanjutan.** (1) Deployment shadow mode pada jaringan hidup dengan pelatihan ulang berkala
dan deteksi drift. (2) Memisahkan penjelasan dari jalur request ke worker pengayaan asinkron. (3)
Evaluasi adversarial atas penjelasan oklusi (bisakah flow yang dirancang khusus membalik atribusi
tanpa mengubah skor?). (4) Pemetaan MITRE yang dipelajari, berkondisi pada keluarga dan konteks flow.
(5) Menguji `IptablesDriver` dan alur HITL nyata dengan latensi tinjauan analis. (6) Studi deployment
yang menjaga privasi (agregasi, jendela purge) selaras dengan UU PDP.

## Rencana Deployment ke Server (Coolify)

Kebutuhan deployment produksi kami terpetakan sebagai berikut.

| Tahap | Tindakan |
|---|---|
| Build | Fork/kloning repositori; Coolify mendeteksi `docker/docker-compose.yml` (base directory `docker`). |
| Env | `AI_SERVICE_URL`, `AI_MODEL_PATH`, `AIIDS_MODE`; ambang dan daftar putih masih konstanta di `soar_service.py` (perlu dijadikan env var lebih dulu). |
| Domain | Hanya `layer3-ai` yang diekspos; TLS otomatis Let's Encrypt; `/health` sebagai healthcheck Coolify. |
| Volume | `results/` dipasang persisten (bukti alert, insiden, audit). |
| Data | `data/cicids2017_cleaned.csv` tidak di-commit; unduh saat deploy atau pakai source Zeek pada host. |
| Keamanan | `layer4-siem`/`layer5-soar` hanya jaringan internal; HITL lewat SSH/hitl_cli, bukan endpoint publik; `DryRunDriver` sampai diuji di jaringan kampus. |
| Operasi | Alertmanager/Uptime Kuma ke `/health`; rotasi JSONL; badge "status sistem". |

: Langkah deployment ke Coolify.

Dua hal yang perlu diubah sebelum produksi: gerbang HITL jangan lewat HTTP publik (CLI lewat SSH
lebih aman), dan `DryRunDriver` diganti `IptablesDriver` hanya setelah uji isolated di lab.
Detail operasionalnya (perintah curl, variabel lingkungan, rotasi log) kami kumpulkan di
`docs/COOLIFY.md` pada repositori.

## Pengembangan Lanjutan

Enam arah berikut kami susun sebagai kelanjutan dari keterbatasan yang baru saja disebut: (a)
deployment mode bayangan pada jaringan kampus dengan pelatihan ulang berkala dan pemantauan drift;
(b) evaluasi adversarial berikut uji evasion slow-rate untuk mengukur seberapa jauh model tetap
andal ketika penyerang menurunkan laju; (c) pemisahan penjelasan ke worker asinkron agar jalur
request tetap di bawah target latensi; (d) pemetaan MITRE ATT&CK yang dipelajari per keluarga dan
konteks flow; (e) uji `IptablesDriver` dan alur HITL dengan latensi analis nyata; dan (f) prosedur
retensi serta anonimisasi yang lebih ketat, sejalan dengan UU PDP.

# Ucapan Terima Kasih

Penulis berterima kasih kepada staf mata kuliah PJ065 Cyber Security atas panduan tugas yang
membingkai karya ini, serta pemelihara dataset CICIDS2017 dan tumpukan open source yang dipakai.

# Daftar Pustaka

::: {#refs}
:::


# Lampiran: Artefak dan Reproduksi

**Repositori.** <https://github.com/beniNF/ai-ids-e2e> (kode, berkas Docker, simulasi, skrip
pengukuran, gambar, hasil).

**Video demo (7–10 menit).** [VIDEO_LINK_PLACEHOLDER]

**Reproduksi.**

1. `pip install -r requirements.txt`
2. `kaggle datasets download -d ericanacletoribeiro/cicids2017-cleaned-and-preprocessed -p data --unzip`
3. `python3 scripts/train_model.py` → `results/metrics.json`, `artifacts/model.pkl`, `artifacts/model.onnx`
4. `python3 scripts/benchmark_latency.py` → `results/latency_bench.json`
5. `python3 scripts/run_e2e.py` dan `python3 scripts/run_simulation.py`
6. `python3 scripts/stream_runner.py --source replay --rate 200 --max 5000`
7. `python3 scripts/make_figures.py` → `paper/figures/*.png`
8. `cd docker && docker compose up --build`
