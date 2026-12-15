/* app.js
   Menghubungkan logika (totp.js) dengan halaman (index.html).
   Isinya: berpindah layar, membaca isian, memanggil fungsi di totp.js,
   lalu menulis hasilnya ke halaman. */

const $ = (id) => document.getElementById(id);

const el = {
  // layar periksa
  didengar: $('didengar'),
  tombolPeriksa: $('tombolPeriksa'),
  hasil: $('hasil'),
  hasilJudul: $('hasilJudul'),
  hasilIsi: $('hasilIsi'),
  stripUji: $('stripUji'),
  peserta: $('peserta'),
  kondisi: $('kondisi'),
  tombolMulai: $('tombolMulai'),
  tombolSelesaiBaca: $('tombolSelesaiBaca'),
  stopwatch: $('stopwatch'),
  tombolBukaKunciStrip: $('tombolBukaKunciStrip'),
  kotakDesak: $('kotakDesak'),
  desakPesan: $('desakPesan'),
  desakAwal: $('desakAwal'),
  desakSisa: $('desakSisa'),
  desakAkhir: $('desakAkhir'),
  tombolLewati: $('tombolLewati'),
  // layar tampil
  kode: $('kode'),
  detikSisa: $('detikSisa'),
  // beranda
  statusKunci: $('statusKunci'),
  // layar pasang
  pesanBagikan: $('pesanBagikan'),
  tautan: $('tautan'),
  tombolBaru: $('tombolBaru'),
  kunci: $('kunci'),
  galatKunci: $('galatKunci'),
  // layar pengaturan
  digit: $('digit'),
  detik: $('detik'),
  toleransi: $('toleransi'),
  batas: $('batas'),
  cara: $('cara'),
  statusKunciPengaturan: $('statusKunciPengaturan'),
  tombolBukaKunciPengaturan: $('tombolBukaKunciPengaturan'),
  // layar kekuatan
  uKemungkinan: $('uKemungkinan'),
  uBit: $('uBit'),
  uValid: $('uValid'),
  uBitEfektif: $('uBitEfektif'),
  uPeluang: $('uPeluang'),
  uSetengah: $('uSetengah'),
  uBatas: $('uBatas'),
  tabelTebakan: $('tabelTebakan'),
  catatanSeragam: $('catatanSeragam'),
  // layar catatan uji
  modeUji: $('modeUji'),
  ringkasJumlah: $('uJumlah'),
  ringkasDilewati: $('uDilewati'),
  ringkasSemuaBenar: $('uSemuaBenar'),
  ringkasAngkaBenar: $('uAngkaBenar'),
  ringkasRataTotal: $('uRataTotal'),
  ringkasTengahTotal: $('uTengahTotal'),
  ringkasRataBaca: $('uRataBaca'),
  tabelUji: $('tabelUji'),
  areaSalin: $('areaSalin'),
  // layar tekanan waktu
  tekananAktif: $('tekananAktif'),
  desakDetik: $('desakDetik'),
  desakPesanIsi: $('desakPesanIsi'),
  sediakanLewati: $('sediakanLewati'),
  // layar serangan
  ringkasUlang: $('ringkasUlang'),
  tabelUlang: $('tabelUlang'),
  pengantarMenebak: $('pengantarMenebak'),
  detikTebakan: $('detikTebakan'),
  tabelMenebak: $('tabelMenebak'),
  catatanMenebak: $('catatanMenebak'),
  // layar riwayat dan teknis
  riwayat: $('riwayat'),
  ujiBawaan: $('ujiBawaan'),
};

const LAMA_KUNCI_MS = LAMA_KUNCI_DETIK * 1000; // pemeriksa terkunci setelah terlalu banyak salah (lamanya di totp.js)

let kunciByte = null;            // kunci dalam bentuk byte; null kalau kunci belum benar
let asalKunci = 'baru';          // 'tautan', 'disimpan', 'baru', atau 'manual'
let catatanAwal = '';            // pesan tambahan di beranda, misalnya kalau tautan rusak
let kodeTampil = null;           // kode yang sedang tampil, supaya tidak dihitung ulang tiap 0,25 detik
const sudahDipakai = new Set();  // nomor jendela yang kodenya sudah pernah diterima
let jumlahRiwayat = 0;

let salahBerturut = 0;           // berapa kali berturut-turut kode tidak cocok
let terkunciSampai = 0;          // jam (ms) sampai kapan pemeriksa terkunci; 0 = tidak terkunci
let tampakTerkunci = false;      // supaya perubahan terkunci/terbuka hanya diproses sekali
let salahSaatKunci = 0;          // berapa kali salah ketika kunci menutup
let desakMulai = null;           // jam (ms) hitung mundur tekanan waktu dimulai; null = tidak berjalan

let percobaanBerjalan = null;    // percobaan uji yang sedang berlangsung
const catatanUji = [];           // semua percobaan uji yang sudah selesai

// Nilai pengaturan sekarang
const ambilDigit = () => Number(el.digit.value);
const ambilDetik = () => Number(el.detik.value);
const ambilToleransi = () => Number(el.toleransi.value);
const ambilBatas = () => Number(el.batas.value);


/* ---------- Berpindah layar ---------- */

// Tiap layar adalah <section class="layar" id="layar-NAMA">. Hanya satu yang tampil.
// Tombol Kembali di HP (dan tombol Kembali di halaman) kembali ke layar sebelumnya.
const tumpukan = [];             // layar-layar yang pernah dibuka sebelum yang sekarang
let layarSekarang = 'beranda';
let bisaRiwayat = true;          // false kalau peramban menolak history.pushState

function tampilkanLayar(nama) {
  const sebelumnya = layarSekarang;
  for (const bagian of document.querySelectorAll('.layar')) {
    bagian.hidden = bagian.id !== 'layar-' + nama;
  }
  layarSekarang = nama;
  window.scrollTo(0, 0);
  if (sebelumnya === 'periksa' && nama !== 'periksa') batalkanPercobaan();
  masukLayar(nama);
}

function pergi(nama) {
  tumpukan.push(layarSekarang);
  try {
    history.pushState({ layar: nama }, '');
  } catch (galat) {
    bisaRiwayat = false;
  }
  tampilkanLayar(nama);
}

function kembali() {
  if (tumpukan.length === 0) {
    tampilkanLayar('beranda');
  } else if (bisaRiwayat) {
    history.back();              // memicu popstate di bawah
  } else {
    tampilkanLayar(tumpukan.pop());
  }
}

window.addEventListener('popstate', () => {
  tampilkanLayar(tumpukan.length ? tumpukan.pop() : 'beranda');
});

// Hal yang disiapkan setiap kali sebuah layar dibuka.
function masukLayar(nama) {
  if (nama === 'beranda') {
    perbaruiStatusKunci();
  } else if (nama === 'periksa') {
    el.didengar.value = '';
    el.hasil.hidden = true;
    el.stripUji.hidden = !el.modeUji.checked;
    tampakTerkunci = false;      // paksa pesan terkunci ditulis ulang kalau masih terkunci
    desakMulai = el.tekananAktif.checked ? Date.now() : null;
    segarkanKunci();
    perbaruiDesak();
  } else if (nama === 'tampil') {
    kodeTampil = null;
    perbaruiTampilan();
  } else if (nama === 'pasang') {
    el.pesanBagikan.textContent = '';
    el.tautan.hidden = true;
    batalkanKonfirmasiKunciBaru();
  } else if (nama === 'kekuatan') {
    perbaruiKekuatan();
  } else if (nama === 'catatan') {
    perbaruiCatatanUji();
  } else if (nama === 'pengaturan') {
    segarkanKunci();             // memperbarui tulisan status terkunci
  } else if (nama === 'serangulang') {
    perbaruiSeranganUlang();
  } else if (nama === 'serangmenebak') {
    perbaruiMenebak();
  }
}


/* ---------- Kunci, tautan, dan penyimpanan ---------- */

const NAMA_SIMPANAN = 'kodeKeluarga';

// Menyimpan kunci dan pengaturan di HP ini supaya tidak perlu membuka tautan lagi.
// Penyimpanan bisa gagal (mode pribadi, dll), jadi semua dibungkus try.
function simpan() {
  try {
    localStorage.setItem(NAMA_SIMPANAN, JSON.stringify({
      k: el.kunci.value, d: ambilDigit(), t: ambilDetik(),
      tol: ambilToleransi(), batas: ambilBatas(), cara: el.cara.value,
    }));
  } catch (galat) { /* tidak apa-apa, hanya kenyamanan */ }
}

function muatSimpanan() {
  try {
    return JSON.parse(localStorage.getItem(NAMA_SIMPANAN));
  } catch (galat) {
    return null;
  }
}

// Mengisi pilihan hanya kalau nilainya memang salah satu pilihan yang ada.
function isiPilihan(select, nilai) {
  const ada = [...select.options].some((o) => o.value === String(nilai));
  if (ada) select.value = String(nilai);
}

// Membaca bagian setelah tanda # di alamat: #k=KUNCI&d=6&t=30
function bacaTautan() {
  const isi = new URLSearchParams(location.hash.slice(1));
  const k = isi.get('k');
  if (!k) return null;
  return { k, d: isi.get('d'), t: isi.get('t') };
}

function buatTautan() {
  const dasar = location.href.split('#')[0];
  return dasar + '#k=' + encodeURIComponent(el.kunci.value) + '&d=' + ambilDigit() + '&t=' + ambilDetik();
}

function bacaKunci() {
  try {
    kunciByte = kunciKeByte(el.kunci.value);
    el.galatKunci.textContent = '';
  } catch (galat) {
    kunciByte = null;
    el.galatKunci.textContent = galat.message;
  }
  kodeTampil = null;
  sudahDipakai.clear();
  batalkanPercobaan();
}

function pakaiKunciBaru() {
  el.kunci.value = buatKunciBaru();
  asalKunci = 'baru';
  bacaKunci();
  simpan();
}

// Dua langkah supaya kode rahasia tidak terganti karena salah tekan.
function batalkanKonfirmasiKunciBaru() {
  el.tombolBaru.dataset.yakin = '';
  el.tombolBaru.textContent = 'Buat kode rahasia baru';
}

function mintaKunciBaru() {
  if (el.tombolBaru.dataset.yakin !== 'ya') {
    el.tombolBaru.dataset.yakin = 'ya';
    el.tombolBaru.textContent = 'Yakin? Tekan lagi untuk mengganti';
    setTimeout(batalkanKonfirmasiKunciBaru, 4000);
    return;
  }
  batalkanKonfirmasiKunciBaru();
  pakaiKunciBaru();
  el.pesanBagikan.textContent = 'Kode rahasia baru sudah dibuat. Bagikan tautannya lagi ke HP lain.';
}

function perbaruiStatusKunci() {
  if (!kunciByte) {
    el.statusKunci.textContent = 'Kode rahasia belum benar. Buka "Pasang kode rahasia" di bawah.';
    return;
  }
  const kalimat = {
    tautan: 'Kode rahasia dari tautan sudah terpasang di HP ini.',
    disimpan: 'Kode rahasia sudah tersimpan di HP ini.',
    baru: 'Kode rahasia baru dibuat di HP ini. Agar cocok dengan HP lain, bagikan lewat "Pasang kode rahasia".',
    manual: 'Kode rahasia diketik sendiri di HP ini.',
  };
  el.statusKunci.textContent = (catatanAwal ? catatanAwal + ' ' : '') + kalimat[asalKunci];
}

async function bagikanTautan() {
  if (!kunciByte) {
    el.pesanBagikan.textContent = 'Kode rahasia belum benar, jadi belum ada yang bisa dibagikan.';
    return;
  }
  const url = buatTautan();
  if (navigator.share) {
    try {
      await navigator.share({
        title: 'Kode rahasia keluarga',
        text: 'Buka tautan ini di HP Anda untuk memasang kode rahasia keluarga.',
        url,
      });
      el.pesanBagikan.textContent = 'Tautan sudah dikirim.';
      return;
    } catch (galat) {
      if (galat.name === 'AbortError') return; // pengguna menutup menu bagikan
      // gagal karena hal lain: coba salin saja
    }
  }
  try {
    await navigator.clipboard.writeText(url);
    el.tautan.hidden = true;
    el.pesanBagikan.textContent = 'Tautan sudah disalin. Tempelkan di WhatsApp atau SMS.';
  } catch (galat) {
    el.tautan.value = url;
    el.tautan.hidden = false;
    el.tautan.select();
    el.pesanBagikan.textContent = 'Salin tautan di bawah ini, lalu tempelkan di WhatsApp atau SMS.';
  }
}


/* ---------- Kode yang tampil dan hitung mundurnya ---------- */

// Dipanggil 4 kali per detik, di layar mana pun.
async function perbaruiTampilan() {
  perbaruiStopwatch();
  segarkanKunci();
  perbaruiDesak();

  if (layarSekarang !== 'tampil') return;

  if (!kunciByte) {
    el.kode.textContent = '—';
    el.detikSisa.textContent = '–';
    el.kode.style.setProperty('--sisa', '0%');
    return;
  }

  const sekarang = Date.now();
  const detik = ambilDetik();
  const digit = ambilDigit();
  const cara = el.cara.value;
  const nomor = nomorJendela(sekarang, detik);

  // Hitung ulang hanya kalau jendela atau pengaturannya berubah.
  const perluHitung = !kodeTampil || kodeTampil.nomor !== nomor ||
    kodeTampil.digit !== digit || kodeTampil.detik !== detik || kodeTampil.cara !== cara;
  if (perluHitung) {
    const teks = await hitungKode(kunciByte, nomor, digit);
    kodeTampil = { nomor, detik, digit, cara, teks };
    const tertulis = formatKode(teks, cara);
    el.kode.textContent = tertulis;
    el.kode.classList.toggle('panjang', tertulis.length > 9);
  }

  // Sisa waktu di jendela ini. Stabilo di belakang kode ikut memendek.
  const sisa = detik - ((sekarang / 1000) % detik);
  el.detikSisa.textContent = Math.ceil(sisa);
  el.kode.style.setProperty('--sisa', (sisa / detik * 100).toFixed(1) + '%');
  el.kode.classList.toggle('hampir-habis', sisa <= 5);
}


/* ---------- Kekuatan kode ---------- */

// 1000000 jadi "1.000.000" (titik pemisah ribuan seperti di Indonesia)
const angka = (n) => n.toLocaleString('id-ID', { maximumFractionDigits: 0 });
// 19.93 jadi "19,93 bit"
const bitTeks = (n) =>
  n.toLocaleString('id-ID', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' bit';
// Peluang 0 sampai 1 jadi persen dengan 2 angka penting: 0.000002 jadi "0,0002%"
const persen = (p) => (p * 100).toLocaleString('id-ID', { maximumSignificantDigits: 2 }) + '%';
// 87.5 jadi "87,5%"
const persenBiasa = (n) => n.toLocaleString('id-ID', { maximumFractionDigits: 1 }) + '%';
// 3.456 jadi "3,46 dtk"
const detikTeks = (n) =>
  n.toLocaleString('id-ID', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' dtk';

function tambahBaris(tbody, isiSel) {
  const baris = document.createElement('tr');
  for (const isi of isiSel) {
    const sel = document.createElement('td');
    sel.textContent = isi;
    baris.appendChild(sel);
  }
  tbody.appendChild(baris);
  return baris;
}

function perbaruiKekuatan() {
  const k = hitungKekuatan(ambilDigit(), ambilToleransi());

  el.uKemungkinan.textContent = angka(k.kemungkinan);
  el.uBit.textContent = bitTeks(k.bit);
  el.uValid.textContent = k.kodeValid + ' kode';
  el.uBitEfektif.textContent = bitTeks(k.bitEfektif);

  const habisDibagi = k.kemungkinan % k.kodeValid === 0;
  el.uPeluang.textContent =
    (habisDibagi ? '1 dari ' : 'sekitar 1 dari ') + angka(Math.round(k.kemungkinan / k.kodeValid)) +
    ' (' + persen(k.peluangSatu) + ')';
  el.uSetengah.textContent = angka(k.tebakanUntukSetengah);

  // Dengan batas salah berturut-turut, penyerang hanya punya sekian tebakan sebelum pemeriksa terkunci.
  const batas = ambilBatas();
  el.uBatas.textContent = batas === 0
    ? 'tidak dibatasi'
    : batas + ' tebakan: ' + persen(peluangBerhasil(k, batas));

  el.tabelTebakan.textContent = '';
  for (const jumlahTebakan of [1, 3, 10, 100, 1000]) {
    tambahBaris(el.tabelTebakan, [angka(jumlahTebakan), persen(peluangBerhasil(k, jumlahTebakan))]);
  }

  el.catatanSeragam.textContent =
    'Hitungan ini mengandaikan semua kode sama mungkin. Karena cara RFC memotong angka, ' +
    'kode yang paling mungkin muncul sekitar ' + persen(k.kelebihanTerbesar) + ' lebih sering dari rata-rata.';
}


/* ---------- Batas percobaan ---------- */

function sedangTerkunci() {
  return Date.now() < terkunciSampai;
}

function bukaKunci() {
  terkunciSampai = 0;
  salahBerturut = 0;
  segarkanKunci();
}

function pesanTerkunci() {
  tampilkanHasil('gagal', 'Terkunci.',
    'Sudah ' + salahSaatKunci + ' kali salah. Tutup telepon, lalu hubungi keluarga Anda ' +
    'dengan nomor yang sudah Anda simpan. Bisa dicoba lagi sekitar 5 menit lagi.');
}

// Dipanggil 4 kali per detik. Hanya bertindak kalau status terkunci berubah.
function segarkanKunci() {
  const terkunci = sedangTerkunci();

  if (terkunci) {
    const sisaDetik = Math.ceil((terkunciSampai - Date.now()) / 1000);
    const menit = Math.floor(sisaDetik / 60);
    const detik = String(sisaDetik % 60).padStart(2, '0');
    el.statusKunciPengaturan.textContent = 'Pemeriksa sedang terkunci. Sisa ' + menit + ':' + detik + '.';
  } else {
    el.statusKunciPengaturan.textContent = 'Pemeriksa tidak terkunci.';
  }
  el.tombolBukaKunciPengaturan.hidden = !terkunci;
  el.tombolBukaKunciStrip.hidden = !(terkunci && el.modeUji.checked);

  if (terkunci === tampakTerkunci) return;
  tampakTerkunci = terkunci;

  el.didengar.disabled = terkunci;
  el.tombolPeriksa.disabled = terkunci;
  if (terkunci) {
    if (layarSekarang === 'periksa') pesanTerkunci();
  } else {
    salahBerturut = 0;
    el.didengar.value = '';
    if (layarSekarang === 'periksa') el.hasil.hidden = true;
  }
}


/* ---------- Tekanan waktu ---------- */

// Kotak desakan dengan hitung mundur di layar periksa, untuk sesi uji ketika peneliti
// berperan sebagai penelepon yang mendesak. Hitung mundur tidak menghentikan apa pun:
// yang diukur adalah apa yang dilakukan peserta di bawah desakan.
function perbaruiDesak() {
  const dipakai = el.tekananAktif.checked && layarSekarang === 'periksa' && !sedangTerkunci();
  el.tombolLewati.hidden = !(dipakai && el.sediakanLewati.checked);
  const tampil = dipakai && desakMulai !== null;
  el.kotakDesak.hidden = !tampil;
  if (!tampil) return;

  el.desakPesan.textContent = el.desakPesanIsi.value || 'Cepat!';
  const sisa = Math.max(0, Math.ceil(Number(el.desakDetik.value) - (Date.now() - desakMulai) / 1000));
  const habis = sisa === 0;
  el.desakAwal.hidden = habis;
  el.desakAkhir.hidden = habis;
  el.desakSisa.textContent = habis ? 'Waktu habis.' : String(sisa);
}

// Peserta memilih tidak memeriksa kode. Dicatat terpisah dari percobaan yang diperiksa.
function lewati() {
  if (!kunciByte || sedangTerkunci()) return;
  if (el.modeUji.checked && !percobaanBerjalan) {
    tampilkanHasil('peringatan', 'Mode uji menyala.', 'Peneliti perlu menekan Mulai dengar dulu supaya waktunya tercatat.');
    return;
  }
  tampilkanHasil('peringatan', 'Pemeriksaan dilewati.', 'Dicatat bahwa Anda memilih tidak memeriksa kode.');
  catatRiwayat('', 'dilewati');
  if (el.modeUji.checked && percobaanBerjalan) catatUji('', 'dilewati', true);
  desakMulai = null;
  perbaruiDesak();
}


/* ---------- Simulasi serangan ---------- */

async function perbaruiSeranganUlang() {
  if (!kunciByte) {
    el.ringkasUlang.textContent = 'Kode rahasia belum benar.';
    el.tabelUlang.textContent = '';
    return;
  }
  el.ringkasUlang.textContent = 'Menghitung...';
  const detik = ambilDetik();
  const r = await simulasiSerangUlang(kunciByte, detik, ambilDigit(), ambilToleransi());

  let kalimat = r.diterimaSampai < 0
    ? 'Kode yang tersadap tidak pernah diterima.'
    : 'Kode yang tersadap masih diterima sampai ' + r.diterimaSampai +
      ' detik setelah muncul, selama pemeriksa belum memakainya.';
  if (r.baris.some((b) => b.sudahDipakai)) {
    kalimat += ' Peringatan: ada kode yang diterima lagi setelah dipakai. Ini tidak seharusnya terjadi.';
  }
  el.ringkasUlang.textContent = kalimat;

  // Tabel hanya memuat awal dan akhir tiap jendela supaya ringkas.
  el.tabelUlang.textContent = '';
  for (const b of r.baris) {
    if (b.jeda % detik !== 0 && b.jeda % detik !== detik - 1) continue;
    tambahBaris(el.tabelUlang, [b.jeda, b.belumDipakai ? 'Diterima' : 'Ditolak', b.sudahDipakai ? 'Diterima' : 'Ditolak']);
  }
}

function perbaruiMenebak() {
  const digit = ambilDigit();
  const toleransi = ambilToleransi();
  const detikPerTebakan = Number(el.detikTebakan.value);

  el.pengantarMenebak.textContent =
    'Penyerang tidak punya kode rahasia dan menebak angka terus-menerus. Dihitung untuk kode ' +
    digit + ' angka, dengan ' + (toleransi + 1) + ' kode diterima bersamaan.';

  el.tabelMenebak.textContent = '';
  for (const batas of [0, 3, 5]) {
    const k = perkiraanMenebak(digit, toleransi, batas, detikPerTebakan);
    tambahBaris(el.tabelMenebak, [batas === 0 ? 'Tanpa batas' : batas + ' kali', angka(k.tebakanPerJam), persen(k.peluang)]);
  }

  el.catatanMenebak.textContent =
    'Asumsi: satu tebakan memakan ' + detikPerTebakan + ' detik (penyerang membacakan angka, korban mengetik). ' +
    'Setelah terkunci, selama ' + (LAMA_KUNCI_DETIK / 60) + ' menit tidak ada tebakan, lalu hitungan salah mulai lagi. ' +
    'Peluang adalah perkiraan batas atas dan tidak memperhitungkan penyerang yang berganti nomor.';
}


/* ---------- Mode uji ---------- */

// Peneliti menekan Mulai dengar saat penelepon mulai membacakan kode.
// Pada saat itu kita catat jam dan menghitung kode yang SEHARUSNYA didengar (target),
// supaya nanti bisa dibandingkan dengan yang diketik.
async function mulaiDengar() {
  const mulaiPerf = performance.now(); // jam dengan ketelitian milidetik; dicatat paling awal
  if (!kunciByte) {
    tampilkanHasil('peringatan', 'Kode rahasia belum benar.', 'Perbaiki dulu di layar Pasang kode rahasia.');
    return;
  }
  const detik = ambilDetik();
  const nomor = nomorJendela(Date.now(), detik);
  // Kode jendela ini sudah diterima di percobaan sebelumnya: pemeriksa akan menolaknya sebagai
  // kode bekas walaupun diketik dengan benar. Percobaan baru menunggu jendela berikutnya.
  if (sudahDipakai.has(nomor)) {
    const tunggu = Math.ceil(detik - ((Date.now() / 1000) % detik));
    tampilkanHasil('peringatan', 'Tunggu kode berikutnya.',
      'Kode saat ini sudah dipakai di percobaan sebelumnya. Coba lagi dalam ' + tunggu + ' detik.');
    return;
  }
  const target = await hitungKode(kunciByte, nomor, ambilDigit());

  percobaanBerjalan = { mulaiPerf, nomor, target, bacaPerf: null };
  if (el.tekananAktif.checked) desakMulai = Date.now(); // hitung mundur ikut mulai dari sini
  perbaruiDesak();
  el.tombolMulai.disabled = true;
  el.tombolSelesaiBaca.disabled = false;
  el.didengar.value = '';
  tampilkanHasil('peringatan', 'Uji berjalan.', 'Dengarkan kodenya, ketik, lalu tekan Periksa.');
}

function selesaiDibacakan() {
  if (percobaanBerjalan && percobaanBerjalan.bacaPerf === null) {
    percobaanBerjalan.bacaPerf = performance.now();
    el.tombolSelesaiBaca.disabled = true;
  }
}

// Membuang percobaan yang sedang berjalan (kunci atau pengaturan berubah, mode uji dimatikan, atau layar ditinggalkan).
function batalkanPercobaan() {
  percobaanBerjalan = null;
  el.tombolMulai.disabled = false;
  el.tombolSelesaiBaca.disabled = true;
  el.stopwatch.textContent = '0,0 detik';
}

function perbaruiStopwatch() {
  if (!percobaanBerjalan) return;
  const lewat = (performance.now() - percobaanBerjalan.mulaiPerf) / 1000;
  el.stopwatch.textContent = lewat.toLocaleString('id-ID', { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + ' detik';
}

// Dipanggil dari periksa() setelah kode diperiksa, kalau mode uji aktif.
function catatUji(diketik, ringkasanHasil, dilewati = false) {
  const p = percobaanBerjalan;
  const sekarangPerf = performance.now();
  const lintasJendela = nomorJendela(Date.now(), ambilDetik()) !== p.nomor;

  catatanUji.push({
    no: catatanUji.length + 1,
    peserta: el.peserta.value.trim() || '-',
    kondisi: el.kondisi.value.trim(),
    durasiBaca: p.bacaPerf === null ? null : (p.bacaPerf - p.mulaiPerf) / 1000,
    durasiTotal: (sekarangPerf - p.mulaiPerf) / 1000,
    target: p.target,
    diketik,
    angkaBenar: hitungAngkaBenar(p.target, diketik),
    semuaBenar: diketik === p.target,
    lintasJendela,
    hasil: ringkasanHasil,
    digit: ambilDigit(),
    detik: ambilDetik(),
    toleransi: ambilToleransi(),
    waktu: new Date().toISOString(),
    dilewati,
    tekanan: el.tekananAktif.checked,
    batasDesak: Number(el.desakDetik.value),
  });

  batalkanPercobaan();
  perbaruiCatatanUji();
}

function perbaruiCatatanUji() {
  const r = ringkasUji(catatanUji);
  const kosong = '–';
  el.ringkasJumlah.textContent = r ? String(r.jumlah) : kosong;
  const adaDiperiksa = r && r.jumlahDiperiksa > 0;
  el.ringkasDilewati.textContent = r ? String(r.jumlahDilewati) : kosong;
  el.ringkasSemuaBenar.textContent = adaDiperiksa ? persenBiasa(r.persenSemuaBenar) + ' (' + r.semuaBenar + ' dari ' + r.jumlahDiperiksa + ')' : kosong;
  el.ringkasAngkaBenar.textContent = adaDiperiksa ? persenBiasa(r.persenAngkaBenar) + ' (' + r.angkaBenar + ' dari ' + r.jumlahAngka + ' angka)' : kosong;
  el.ringkasRataTotal.textContent = adaDiperiksa ? detikTeks(r.rataTotal) : kosong;
  el.ringkasTengahTotal.textContent = adaDiperiksa ? detikTeks(r.tengahTotal) : kosong;
  el.ringkasRataBaca.textContent = r && r.rataBaca !== null
    ? detikTeks(r.rataBaca) + ' (' + r.jumlahBaca + ' percobaan)' : kosong;

  el.tabelUji.textContent = '';
  for (const p of [...catatanUji].reverse()) { // yang terbaru di atas
    tambahBaris(el.tabelUji, [
      p.no,
      p.peserta,
      p.durasiBaca === null ? '' : detikTeks(p.durasiBaca).replace(' dtk', ''),
      detikTeks(p.durasiTotal).replace(' dtk', ''),
      p.target,
      p.dilewati ? '-' : (p.diketik || '(kosong)'),
      p.dilewati ? '-' : p.angkaBenar + '/' + p.target.length,
      p.hasil + (p.lintasJendela ? ' (lintas jendela)' : ''),
    ]);
  }
}

async function salinTabelUji() {
  const tombol = $('tombolSalinUji');
  const teks = buatTabelUji(catatanUji);
  try {
    await navigator.clipboard.writeText(teks);
    el.areaSalin.hidden = true;
    tombol.textContent = 'Sudah disalin';
  } catch (galat) {
    // Peramban menolak menyalin otomatis: tampilkan teksnya supaya bisa disalin manual.
    el.areaSalin.value = teks;
    el.areaSalin.hidden = false;
    el.areaSalin.select();
    tombol.textContent = 'Salin manual (Ctrl+C)';
  }
  setTimeout(() => { tombol.textContent = 'Salin tabel'; }, 2500);
}

function hapusCatatanUji() {
  if (catatanUji.length === 0) return;
  // Tombol dua langkah, supaya catatan tidak hilang karena salah tekan.
  const tombol = $('tombolHapusUji');
  if (tombol.dataset.yakin !== 'ya') {
    tombol.dataset.yakin = 'ya';
    tombol.textContent = 'Yakin? Tekan lagi';
    setTimeout(() => { tombol.dataset.yakin = ''; tombol.textContent = 'Hapus catatan'; }, 3000);
    return;
  }
  catatanUji.length = 0;
  tombol.dataset.yakin = '';
  tombol.textContent = 'Hapus catatan';
  el.areaSalin.hidden = true;
  perbaruiCatatanUji();
}

function gantiModeUji() {
  el.stripUji.hidden = !el.modeUji.checked;
  if (!el.modeUji.checked) batalkanPercobaan();
  segarkanKunci();
}


/* ---------- Memeriksa kode ---------- */

// jenis: 'cocok', 'peringatan', atau 'gagal' (menentukan warna kotak hasil)
function tampilkanHasil(jenis, judul, isi) {
  el.hasil.hidden = false;
  el.hasil.className = 'hasil ' + jenis;
  el.hasilJudul.textContent = judul;
  el.hasilIsi.textContent = isi;
}

function catatRiwayat(diketik, ringkasan) {
  if (jumlahRiwayat === 0) el.riwayat.textContent = ''; // hapus tulisan "Belum ada"
  jumlahRiwayat++;

  const baris = document.createElement('tr');
  const waktu = new Date().toLocaleTimeString('id-ID');
  for (const isi of [waktu, diketik || '(kosong)', ringkasan]) {
    const sel = document.createElement('td');
    sel.textContent = isi;
    baris.appendChild(sel);
  }
  el.riwayat.insertBefore(baris, el.riwayat.firstChild); // yang terbaru di atas
}

async function periksa() {
  if (!kunciByte) {
    tampilkanHasil('peringatan', 'Kode rahasia belum benar.', 'Buka "Pasang kode rahasia" dari beranda.');
    return;
  }
  if (sedangTerkunci()) {
    pesanTerkunci();
    return;
  }
  // Di mode uji, waktu hanya tercatat kalau Mulai dengar sudah ditekan.
  if (el.modeUji.checked && !percobaanBerjalan) {
    tampilkanHasil('peringatan', 'Mode uji menyala.', 'Peneliti perlu menekan Mulai dengar dulu supaya waktunya tercatat.');
    return;
  }

  const diketik = el.didengar.value.replace(/\D/g, ''); // hanya angka; spasi dan huruf diabaikan
  const digit = ambilDigit();
  const toleransi = ambilToleransi();
  const batas = ambilBatas();
  const hasil = await periksaKode(kunciByte, diketik, Date.now(), ambilDetik(), digit, toleransi, sudahDipakai);

  let ringkasan; // satu kalimat pendek untuk riwayat dan catatan uji
  if (hasil.status === 'panjang_salah') {
    if (diketik.length === 0) {
      tampilkanHasil('peringatan', 'Belum ada angka.', 'Ketik dulu angka yang Anda dengar.');
    } else {
      tampilkanHasil('peringatan', 'Angkanya belum pas.',
        'Kode harus ' + digit + ' angka. Anda mengetik ' + diketik.length + ' angka.');
    }
    ringkasan = 'panjang salah';

  } else if (hasil.status === 'cocok') {
    salahBerturut = 0;
    desakMulai = null;           // sudah cocok: desakan berhenti
    perbaruiDesak();
    sudahDipakai.add(hasil.nomor); // catat, supaya kode yang sama tidak diterima dua kali
    tampilkanHasil('cocok', 'Cocok.',
      'Penelepon memegang kode rahasia yang sama dengan Anda.' +
      (hasil.mundur > 0 ? ' Angka ini dari beberapa detik lalu, tetapi masih diterima.' : ''));
    ringkasan = hasil.mundur === 0 ? 'cocok' : 'cocok (kode lama, mundur ' + hasil.mundur + ')';

  } else if (hasil.status === 'sudah_dipakai') {
    tampilkanHasil('gagal', 'Angka ini sudah dipakai.', 'Minta penelepon membacakan angka yang baru.');
    el.didengar.value = '';
    ringkasan = 'ditolak (sudah dipakai)';

  } else {
    salahBerturut++;
    el.didengar.value = '';
    if (batas > 0 && salahBerturut >= batas) {
      salahSaatKunci = salahBerturut;
      terkunciSampai = Date.now() + LAMA_KUNCI_MS;
      segarkanKunci(); // menulis pesan terkunci dan mematikan isian
      ringkasan = 'tidak cocok (terkunci)';
    } else {
      tampilkanHasil('gagal', 'Tidak cocok.',
        'Jangan percaya dulu. Minta penelepon membacakan angka yang sedang tampil di HP-nya, lalu coba lagi.' +
        (batas > 0 ? ' Sisa kesempatan: ' + (batas - salahBerturut) + '.' : ''));
      ringkasan = 'tidak cocok';
    }
  }

  catatRiwayat(diketik, ringkasan);
  if (el.modeUji.checked && percobaanBerjalan) catatUji(diketik, ringkasan);
}


/* ---------- Mulai ---------- */

// Menentukan kunci dan pengaturan awal: dari tautan kalau ada, lalu dari simpanan, lalu buat baru.
function siapkanAwal() {
  const simpanan = muatSimpanan();
  if (simpanan) {
    isiPilihan(el.digit, simpanan.d);
    isiPilihan(el.detik, simpanan.t);
    isiPilihan(el.toleransi, simpanan.tol);
    isiPilihan(el.batas, simpanan.batas);
    isiPilihan(el.cara, simpanan.cara);
  }

  const tautan = bacaTautan();
  if (tautan) {
    try {
      kunciKeByte(tautan.k); // hanya memeriksa kuncinya sah
      el.kunci.value = tautan.k;
      isiPilihan(el.digit, tautan.d);
      isiPilihan(el.detik, tautan.t);
      asalKunci = 'tautan';
      bacaKunci();
      simpan();
      return;
    } catch (galat) {
      catatanAwal = 'Tautan tidak bisa dibaca, jadi dipakai kode rahasia lain.';
    }
  }

  if (simpanan && simpanan.k) {
    el.kunci.value = simpanan.k;
    asalKunci = 'disimpan';
    bacaKunci();
    if (kunciByte) return;
  }
  pakaiKunciBaru();
}

function mulai() {
  if (!(window.crypto && crypto.subtle)) {
    el.statusKunci.textContent =
      'Peramban ini tidak mendukung Web Crypto, atau halaman tidak dibuka lewat alamat https. Alat ini tidak bisa jalan.';
    return;
  }

  // Semua tombol berpindah layar memakai atribut data-ke="nama" dan data-kembali.
  document.addEventListener('click', (e) => {
    const tujuan = e.target.closest('[data-ke]');
    if (tujuan) { pergi(tujuan.dataset.ke); return; }
    if (e.target.closest('[data-kembali]')) { kembali(); return; }
    if (e.target.closest('[data-buka-kunci]')) bukaKunci();
  });

  // Kalau panjang kode atau lama berlaku berubah, kode yang sudah dipakai dilupakan dan kode dihitung ulang.
  const setelahPengaturanBerubah = () => {
    sudahDipakai.clear();
    batalkanPercobaan(); // target percobaan yang berjalan sudah tidak sesuai pengaturan baru
    kodeTampil = null;
    perbaruiKekuatan();
    simpan();
  };
  el.digit.addEventListener('change', setelahPengaturanBerubah);
  el.detik.addEventListener('change', setelahPengaturanBerubah);
  el.toleransi.addEventListener('change', () => { perbaruiKekuatan(); simpan(); });
  el.batas.addEventListener('change', () => { perbaruiKekuatan(); simpan(); });
  el.cara.addEventListener('change', () => { kodeTampil = null; simpan(); });

  el.kunci.addEventListener('input', () => { asalKunci = 'manual'; bacaKunci(); simpan(); });
  $('tombolBagikan').addEventListener('click', bagikanTautan);
  el.tombolBaru.addEventListener('click', mintaKunciBaru);

  el.tombolPeriksa.addEventListener('click', periksa);
  el.didengar.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); periksa(); }
  });

  el.tombolLewati.addEventListener('click', lewati);
  el.detikTebakan.addEventListener('change', perbaruiMenebak);

  el.modeUji.addEventListener('change', gantiModeUji);
  el.tombolMulai.addEventListener('click', mulaiDengar);
  el.tombolSelesaiBaca.addEventListener('click', selesaiDibacakan);
  $('tombolSalinUji').addEventListener('click', salinTabelUji);
  $('tombolHapusUji').addEventListener('click', hapusCatatanUji);

  siapkanAwal();
  perbaruiKekuatan();
  perbaruiCatatanUji();
  perbaruiStatusKunci();
  setInterval(perbaruiTampilan, 250);

  ujiRFC().then((u) => {
    el.ujiBawaan.textContent = u.lulus === u.total
      ? 'Uji RFC 6238 (SHA-1): ' + u.lulus + ' dari ' + u.total + ' contoh resmi cocok.'
      : 'Uji RFC 6238 GAGAL: hanya ' + u.lulus + ' dari ' + u.total + ' contoh yang cocok.';
  }).catch(() => {
    el.ujiBawaan.textContent = 'Uji bawaan tidak bisa dijalankan di peramban ini.';
  });
}

mulai();
