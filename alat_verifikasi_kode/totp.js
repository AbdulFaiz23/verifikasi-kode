/* totp.js
   Logika TOTP (RFC 6238). File ini tidak menyentuh tampilan sama sekali,
   jadi bisa dibaca dan diuji sendiri.

   Cara kerja singkat:
   1. Dua orang memegang kunci rahasia yang sama.
   2. Waktu dibagi menjadi jendela, misalnya 30 detik per jendela.
      Nomor jendela = detik sejak 1 Januari 1970 dibagi 30, dibulatkan ke bawah.
   3. Kunci dan nomor jendela diolah dengan HMAC-SHA-1 menjadi 20 byte acakan.
   4. Dari 20 byte itu diambil 4 byte, diubah jadi satu angka besar,
      lalu diambil beberapa digit terakhirnya. Itulah kodenya.
   Selama kunci dan jam sama, kedua orang mendapat kode yang sama. */


/* ---------- Kunci: teks Base32 <-> byte ---------- */

// Kunci ditulis dengan 32 karakter ini supaya mudah dibaca dan diketik manusia.
const HURUF_BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// Mengubah teks kunci (yang dilihat orang) menjadi deretan byte (yang dipakai komputer).
// Tiap huruf mewakili 5 bit. Semua bit disambung, lalu dipotong per 8 bit.
function kunciKeByte(teks) {
  const bersih = teks.toUpperCase().replace(/[\s=-]/g, ''); // spasi, tanda = dan - diabaikan
  if (bersih === '') {
    throw new Error('Kunci masih kosong.');
  }

  let deretBit = '';
  for (const huruf of bersih) {
    const nilai = HURUF_BASE32.indexOf(huruf);
    if (nilai < 0) {
      throw new Error('Kunci hanya boleh berisi huruf A sampai Z dan angka 2 sampai 7.');
    }
    deretBit += nilai.toString(2).padStart(5, '0'); // misal nilai 5 jadi "00101"
  }

  const hasil = [];
  for (let i = 0; i + 8 <= deretBit.length; i += 8) {
    hasil.push(parseInt(deretBit.slice(i, i + 8), 2));
  }
  if (hasil.length < 10) {
    throw new Error('Kunci terlalu pendek. Pakai minimal 16 karakter.');
  }
  return new Uint8Array(hasil);
}

// Kebalikannya: byte menjadi teks kunci.
function byteKeKunci(byte) {
  let deretBit = '';
  for (const b of byte) {
    deretBit += b.toString(2).padStart(8, '0');
  }
  let hasil = '';
  for (let i = 0; i < deretBit.length; i += 5) {
    const potongan = deretBit.slice(i, i + 5).padEnd(5, '0');
    hasil += HURUF_BASE32[parseInt(potongan, 2)];
  }
  return hasil;
}

// Membuat kunci acak sepanjang 20 byte (jadi 32 karakter). Pembangkit acaknya
// bawaan peramban dan aman untuk keperluan kunci.
function buatKunciBaru() {
  const byte = new Uint8Array(20);
  crypto.getRandomValues(byte);
  return byteKeKunci(byte);
}


/* ---------- Menghitung kode ---------- */

// Nomor jendela waktu: jam yang sama selalu memberi nomor yang sama.
function nomorJendela(waktuMs, detikPerJendela) {
  return Math.floor(waktuMs / 1000 / detikPerJendela);
}

// Menghitung kode untuk satu jendela. (Fungsi ini disebut HOTP di RFC 4226;
// TOTP hanya memakai nomor jendela sebagai penghitungnya.)
async function hitungKode(kunciByte, nomor, jumlahDigit) {
  // Siapkan kunci untuk HMAC-SHA-1.
  const kunci = await crypto.subtle.importKey(
    'raw', kunciByte, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );

  // Nomor jendela ditulis sebagai 8 byte: 4 byte depan, 4 byte belakang.
  const pesan = new DataView(new ArrayBuffer(8));
  pesan.setUint32(0, Math.floor(nomor / 4294967296));
  pesan.setUint32(4, nomor % 4294967296);

  // Langkah 3: HMAC-SHA-1 menghasilkan 20 byte.
  const hasil = new Uint8Array(await crypto.subtle.sign('HMAC', kunci, pesan.buffer));

  // Langkah 4: 4 bit terakhir menentukan dari byte ke berapa kita mengambil 4 byte.
  const posisi = hasil[19] & 0x0f;
  const angka =
    ((hasil[posisi] & 0x7f) << 24) |   // 0x7f membuang bit paling depan supaya angkanya tidak negatif
    (hasil[posisi + 1] << 16) |
    (hasil[posisi + 2] << 8) |
    hasil[posisi + 3];

  // Ambil digit terakhir saja, dan tambahkan angka 0 di depan kalau kurang.
  return String(angka % 10 ** jumlahDigit).padStart(jumlahDigit, '0');
}


/* ---------- Memeriksa kode yang didengar ---------- */

// Hasilnya salah satu dari:
//   { status: 'panjang_salah' }                   jumlah angka tidak sesuai
//   { status: 'cocok', nomor, mundur }            cocok; mundur = berapa jendela ke belakang (0 = sekarang)
//   { status: 'sudah_dipakai', nomor, mundur }    cocok, tetapi kode itu sudah pernah diterima
//   { status: 'tidak_cocok' }                     tidak cocok dengan jendela mana pun
// Fungsi ini hanya memeriksa. Mencatat kode yang diterima adalah tugas pemanggilnya
// (lihat app.js), supaya fungsi ini mudah diuji.
async function periksaKode(kunciByte, diketik, waktuMs, detikPerJendela, jumlahDigit, toleransi, sudahDipakai) {
  const angkaSaja = diketik.replace(/\D/g, ''); // buang spasi dan tanda lain
  if (angkaSaja.length !== jumlahDigit) {
    return { status: 'panjang_salah' };
  }

  const sekarang = nomorJendela(waktuMs, detikPerJendela);
  // Coba jendela sekarang dulu, lalu mundur sebanyak toleransi.
  for (let mundur = 0; mundur <= toleransi; mundur++) {
    const nomor = sekarang - mundur;
    if (nomor < 0) break;
    const seharusnya = await hitungKode(kunciByte, nomor, jumlahDigit);
    if (seharusnya === angkaSaja) {
      const status = sudahDipakai.has(nomor) ? 'sudah_dipakai' : 'cocok';
      return { status, nomor, mundur };
    }
  }
  return { status: 'tidak_cocok' };
}


/* ---------- Kekuatan kode ---------- */

// Menghitung seberapa sulit kode ditebak oleh orang yang TIDAK punya kunci.
// Anggapannya: penyerang hanya menebak angka, dan semua kode sama mungkin.
//
//   kemungkinan  = jumlah kode yang bisa muncul. Kode 6 angka: 10^6 = 1.000.000.
//   bit          = kekuatan kode. Tiap 1 bit menggandakan jumlah kemungkinan: bit = log2(kemungkinan).
//   kodeValid    = berapa kode yang diterima pada satu saat: kode sekarang + kode lama
//                  yang masih diterima (toleransi). Semakin banyak yang diterima,
//                  semakin mudah ditebak.
//   peluangSatu  = peluang satu tebakan benar = kodeValid / kemungkinan.
function hitungKekuatan(jumlahDigit, toleransi) {
  const kemungkinan = 10 ** jumlahDigit;
  const kodeValid = toleransi + 1;

  // RFC 6238 memotong hasil HMAC menjadi angka 31 bit (0 sampai 2^31 - 1), lalu diambil
  // sisa baginya dengan 10^digit. 2^31 tidak habis dibagi 10^digit, jadi sebagian kode
  // punya satu "jatah" angka lebih banyak. Di sini dihitung seberapa besar bedanya.
  const jumlahNilai = 2 ** 31;
  const rataRata = jumlahNilai / kemungkinan;
  const kelebihanTerbesar = Math.ceil(rataRata) / rataRata - 1; // 0,0002 berarti 0,02% lebih sering

  return {
    kemungkinan,
    kodeValid,
    bit: Math.log2(kemungkinan),
    bitEfektif: Math.log2(kemungkinan / kodeValid),
    peluangSatu: kodeValid / kemungkinan,
    tebakanUntukSetengah: Math.ceil(0.5 * kemungkinan / kodeValid),
    kelebihanTerbesar,
  };
}

// Peluang minimal ada satu tebakan yang benar kalau penyerang mencoba `jumlahTebakan`
// kode yang berbeda-beda dalam satu jendela waktu. Tiap kode berbeda yang diterima
// menambah peluang sebesar kodeValid / kemungkinan.
function peluangBerhasil(kekuatan, jumlahTebakan) {
  return Math.min(1, jumlahTebakan * kekuatan.kodeValid / kekuatan.kemungkinan);
}


/* ---------- Catatan uji ---------- */

// Satu percobaan uji disimpan sebagai objek dengan isi:
//   no, peserta, kondisi (catatan bebas dari peneliti, misalnya "3-3 tenang"),
//   target (kode yang seharusnya didengar), diketik (angka yang diketik pendengar),
//   angkaBenar, semuaBenar, durasiBaca (detik, boleh null), durasiTotal (detik),
//   lintasJendela, hasil, digit, detik, toleransi, waktu,
//   dilewati (true kalau peserta memilih tidak memeriksa kode), tekanan (true kalau
//   tekanan waktu menyala), batasDesak (detik, kalau tekanan menyala).

// Berapa angka yang benar di posisi yang sama. "123456" lawan "123465" menghasilkan 4.
function hitungAngkaBenar(target, diketik) {
  let benar = 0;
  const panjang = Math.min(target.length, diketik.length);
  for (let i = 0; i < panjang; i++) {
    if (target[i] === diketik[i]) benar++;
  }
  return benar;
}

function rataRata(daftarAngka) {
  return daftarAngka.reduce((jumlah, x) => jumlah + x, 0) / daftarAngka.length;
}

// Nilai tengah: setengah data lebih kecil, setengah lebih besar.
function nilaiTengah(daftarAngka) {
  const urut = [...daftarAngka].sort((a, b) => a - b);
  const tengah = Math.floor(urut.length / 2);
  return urut.length % 2 === 1 ? urut[tengah] : (urut[tengah - 1] + urut[tengah]) / 2;
}

// Ringkasan semua percobaan. Hasilnya null kalau belum ada percobaan.
// Percobaan yang dilewati peserta (tidak memeriksa kode) dihitung terpisah dan tidak
// ikut menghitung ketepatan dan waktu, karena tidak ada kode yang diketik.
function ringkasUji(daftar) {
  if (daftar.length === 0) return null;
  const diperiksa = daftar.filter((p) => !p.dilewati);
  const jumlahDilewati = daftar.length - diperiksa.length;
  if (diperiksa.length === 0) {
    return {
      jumlah: daftar.length, jumlahDiperiksa: 0, jumlahDilewati,
      semuaBenar: 0, persenSemuaBenar: null, angkaBenar: 0, jumlahAngka: 0, persenAngkaBenar: null,
      rataTotal: null, tengahTotal: null, jumlahBaca: 0, rataBaca: null,
    };
  }
  const semuaBenar = diperiksa.filter((p) => p.semuaBenar).length;
  const angkaBenar = diperiksa.reduce((jumlah, p) => jumlah + p.angkaBenar, 0);
  const jumlahAngka = diperiksa.reduce((jumlah, p) => jumlah + p.target.length, 0);
  const waktuTotal = diperiksa.map((p) => p.durasiTotal);
  const waktuBaca = diperiksa.filter((p) => p.durasiBaca !== null).map((p) => p.durasiBaca);
  return {
    jumlah: daftar.length,
    jumlahDiperiksa: diperiksa.length,
    jumlahDilewati,
    semuaBenar,
    persenSemuaBenar: semuaBenar / diperiksa.length * 100,
    angkaBenar,
    jumlahAngka,
    persenAngkaBenar: angkaBenar / jumlahAngka * 100,
    rataTotal: rataRata(waktuTotal),
    tengahTotal: nilaiTengah(waktuTotal),
    jumlahBaca: waktuBaca.length,
    rataBaca: waktuBaca.length > 0 ? rataRata(waktuBaca) : null,
  };
}

// Teks tabel yang bisa ditempel langsung ke Excel atau Google Sheets (kolom dipisah tab).
// Angka desimal memakai koma, seperti pengaturan Excel berbahasa Indonesia.
// Kode ditulis dengan satu spasi di tengah ("012 345") supaya angka 0 di depan tidak hilang.
function buatTabelUji(daftar) {
  const desimal = (n) => n === null ? '' : n.toLocaleString('id-ID', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const berspasi = (teks) => {
    const tengah = Math.ceil(teks.length / 2);
    return teks.length < 2 ? teks : teks.slice(0, tengah) + ' ' + teks.slice(tengah);
  };
  const bersih = (teks) => String(teks).replace(/[\t\r\n]+/g, ' ');
  const ya = (b) => b ? 'ya' : 'tidak';

  const baris = [[
    'no', 'peserta', 'kondisi', 'tekanan_waktu', 'batas_desak_dtk', 'waktu_baca_dtk', 'waktu_total_dtk',
    'kode_target', 'kode_diketik', 'angka_benar', 'jumlah_angka', 'semua_benar', 'dilewati',
    'lintas_jendela', 'hasil',
    'panjang_kode', 'detik_per_jendela', 'toleransi', 'waktu_catat',
  ]];
  for (const p of daftar) {
    baris.push([
      p.no, bersih(p.peserta), bersih(p.kondisi || ''), ya(p.tekanan), p.tekanan ? p.batasDesak : '',
      desimal(p.durasiBaca), desimal(p.durasiTotal),
      berspasi(p.target), berspasi(p.diketik),
      p.angkaBenar, p.target.length, ya(p.semuaBenar), ya(p.dilewati), ya(p.lintasJendela), bersih(p.hasil),
      p.digit, p.detik, p.toleransi, p.waktu,
    ]);
  }
  return baris.map((b) => b.join('\t')).join('\n');
}


/* ---------- Simulasi serangan ---------- */

// Berapa lama pemeriksa terkunci setelah terlalu banyak salah berturut-turut.
const LAMA_KUNCI_DETIK = 300;

// Serangan ulang (replay): penyerang menyadap satu kode yang dibacakan, lalu membacakannya
// lagi kepada pemeriksa. Fungsi ini memakai periksaKode yang asli dengan jam buatan,
// jadi hasilnya sama dengan yang akan terjadi di pemeriksa sungguhan.
// Kode dianggap tersadap tepat saat jendelanya mulai berlaku. Itu kasus terburuk bagi
// pembela: kalau tersadap di akhir jendela, kode lebih cepat kedaluwarsa.
// Hasil: { tersadap, baris: [{ jeda, belumDipakai, sudahDipakai }], diterimaSampai }
//   jeda          = detik sejak kode mulai berlaku
//   belumDipakai  = true kalau serangan diterima padahal pemeriksa belum memakai kode itu
//   sudahDipakai  = sama, tetapi pemeriksa sudah menerima kode itu dari penelepon asli
//   diterimaSampai = jeda terakhir yang masih diterima (-1 kalau tidak pernah)
async function simulasiSerangUlang(kunciByte, detikPerJendela, jumlahDigit, toleransi) {
  const nomorAwal = nomorJendela(Date.now(), detikPerJendela);
  const mulaiMs = nomorAwal * detikPerJendela * 1000;
  const tersadap = await hitungKode(kunciByte, nomorAwal, jumlahDigit);

  const baris = [];
  let diterimaSampai = -1;
  const batasDetik = (toleransi + 2) * detikPerJendela; // sedikit melewati batas toleransi
  for (let jeda = 0; jeda <= batasDetik; jeda++) {
    const waktu = mulaiMs + jeda * 1000;
    const belum = await periksaKode(kunciByte, tersadap, waktu, detikPerJendela, jumlahDigit, toleransi, new Set());
    const sudah = await periksaKode(kunciByte, tersadap, waktu, detikPerJendela, jumlahDigit, toleransi, new Set([nomorAwal]));
    baris.push({ jeda, belumDipakai: belum.status === 'cocok', sudahDipakai: sudah.status === 'cocok' });
    if (belum.status === 'cocok') diterimaSampai = jeda;
  }
  return { tersadap, baris, diterimaSampai };
}

// Serangan menebak: penyerang tidak punya kunci dan terus menebak angka.
// Dengan batas salah berturut-turut B: tiap putaran B tebakan, lalu terkunci selama
// LAMA_KUNCI_DETIK. Tanpa batas (B = 0): menebak terus.
// detikPerTebakan adalah ASUMSI: waktu penyerang membacakan satu angka dan korban mengetiknya.
// Peluang dihitung dengan peluangBerhasil (jumlah tebakan dikali peluang satu tebakan),
// yang merupakan batas atas yang sangat dekat untuk peluang sekecil ini.
function perkiraanMenebak(jumlahDigit, toleransi, batas, detikPerTebakan) {
  const kekuatan = hitungKekuatan(jumlahDigit, toleransi);
  const perJam = batas === 0
    ? 3600 / detikPerTebakan
    : batas * 3600 / (batas * detikPerTebakan + LAMA_KUNCI_DETIK);
  const tebakanPerJam = Math.floor(perJam);
  return { tebakanPerJam, peluang: peluangBerhasil(kekuatan, tebakanPerJam) };
}


/* ---------- Cara menulis kode di layar ---------- */

// Kode yang sama bisa ditampilkan dengan pengelompokan berbeda. Ini hanya soal tampilan:
// angkanya tidak berubah, jadi kekuatan kode juga tidak berubah.
//   'dua'   : dibagi dua kelompok (123 456, atau 1234 5678 untuk 8 angka)
//   'pasang': kelompok dua angka (12 34 56)
//   'satu'  : satu per satu (1 2 3 4 5 6)
//   'polos' : tanpa spasi (123456)
const CARA_TULIS = ['dua', 'pasang', 'satu', 'polos'];

function formatKode(teks, cara) {
  if (cara === 'pasang') return teks.match(/.{1,2}/g).join(' ');
  if (cara === 'satu') return teks.split('').join(' ');
  if (cara === 'polos') return teks;
  const tengah = teks.length / 2; // 'dua' dan nilai yang tidak dikenal
  return teks.slice(0, tengah) + ' ' + teks.slice(tengah);
}


/* ---------- Uji bawaan ---------- */

// Contoh resmi dari RFC 6238 lampiran B: kunci "12345678901234567890",
// jendela 30 detik, kode 8 angka, pada waktu (detik) berikut.
const KUNCI_UJI_RFC = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const CONTOH_RFC = [
  [59, '94287082'],
  [1111111109, '07081804'],
  [1111111111, '14050471'],
  [1234567890, '89005924'],
  [2000000000, '69279037'],
  [20000000000, '65353130'],
];

async function ujiRFC() {
  const kunciByte = kunciKeByte(KUNCI_UJI_RFC);
  let lulus = 0;
  for (const [detikUnix, kodeResmi] of CONTOH_RFC) {
    const kode = await hitungKode(kunciByte, nomorJendela(detikUnix * 1000, 30), 8);
    if (kode === kodeResmi) lulus++;
  }
  return { lulus, total: CONTOH_RFC.length };
}
