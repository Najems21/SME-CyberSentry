"""
Generates backend/dataset/text_supplement_bm_manglish.csv (text,label) - a synthetic
Bahasa Malaysia + Manglish supplement for the text model.

    python backend/build_text_supplement.py
    python database/import_datasets.py
    python backend/train_model.py

Why: the Kaggle email dataset has ~100 sentence templates, no Manglish and almost no
English, so the text model could not score Manglish pages at all. The sentences here
are GENERATED from scam / business patterns (opener + body + action); they are not
real messages. Legitimate sentences deliberately reuse the same topics (bank, parcel,
TAC, bayar, akaun...) so the model has to learn intent, not just topic words.
"""
import csv
import os
import random

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset', 'text_supplement_bm_manglish.csv')
N_PER_GROUP = 1500
R = random.Random(42)

BANK = ['Maybank', 'CIMB', 'RHB', 'Public Bank', 'Bank Islam', 'Hong Leong', 'BSN', 'AmBank', 'bank']
COURIER = ['Pos Laju', 'J&T', 'Ninja Van', 'DHL', 'GDex', 'kurier']
SHOP = ['Shopee', 'Lazada', 'TikTok Shop', 'Touch n Go', 'Grab']
GOV = ['LHDN', 'KWSP', 'JPJ', 'PDRM', 'SPRM', 'Bank Negara', 'mahkamah', 'PERKESO']
AMT = ['RM5', 'RM20', 'RM99', 'RM300', 'RM500', 'RM1500', 'RM3000', 'RM8000', 'RM20000']
HOUR = ['2 jam', '6 jam', '24 jam', '48 jam', 'hari ini', 'malam ini']
DAY = ['Isnin', 'Selasa', 'Rabu', 'Khamis', 'Jumaat', 'Sabtu']
DAYEN = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'next week']
SLOTS = {'bank': BANK, 'cour': COURIER, 'shop': SHOP, 'gov': GOV, 'amt': AMT, 'hour': HOUR, 'day': DAY, 'dayen': DAYEN}

BM_SCAM = {
    'open': ['Notis penting:', 'Amaran {bank}:', 'Makluman {gov}:', 'Perhatian pelanggan {shop},', 'Pelanggan dihormati,', 'Tuan/Puan,', '', '', '',
             'Salam,', 'Pemberitahuan akhir:', 'AWAS!', 'Tahniah!', 'Berita baik!'],
    'body': [
        'akaun {bank} anda telah digantung', 'akaun {shop} anda dikunci kerana aktiviti luar biasa', 'kad debit anda disekat sementara',
        'kad kredit anda digunakan untuk pembelian {amt}', 'transaksi tidak sah berjumlah {amt} telah dikesan', 'seseorang cuba memindahkan wang dari akaun anda',
        'perbankan dalam talian anda akan dinyahaktifkan', 'maklumat peribadi anda telah tamat tempoh', 'nombor telefon anda akan ditamatkan',
        'bungkusan {cour} anda tidak dapat dihantar kerana alamat tidak lengkap', 'parcel anda tersangkut di pusat edaran dan dikenakan caj {amt}',
        'barang kiriman anda disita oleh pihak kastam', 'duti import {amt} belum dijelaskan bagi kiriman anda',
        'anda terpilih sebagai penerima wang tunai {amt}', 'nombor anda bertuah memenangi cabutan {shop}', 'anda layak menerima bonus {amt}',
        'bantuan kewangan {amt} telah diluluskan atas nama anda', 'wang bantuan kerajaan anda belum dituntut', 'bayaran balik {gov} sebanyak {amt} sedia dikreditkan',
        'nama anda terlibat dalam kes pengubahan wang haram', 'waran tangkap dikeluarkan atas nama anda', 'anda mempunyai saman yang belum dibayar',
        'kompaun {gov} {amt} anda akan dibawa ke mahkamah', 'tunggakan {gov} anda belum diselesaikan',
        'pinjaman segera sehingga {amt} tanpa penjamin', 'pinjaman koperasi lulus segera walaupun disenarai hitam', 'pelaburan {amt} dijamin pulangan berganda dalam 3 hari',
        'untung harian {amt} tanpa risiko', 'kerja dari rumah bergaji {amt} sehari', 'tugasan mudah tekan suka dan dapat komisen {amt}',
        'pengeluaran {gov} khas kini dibuka', 'langganan anda tidak dapat diperbaharui', 'baucar percuma {amt} untuk anda', 'mata ganjaran anda akan luput {hour}'],
    'act': [
        'Klik pautan untuk mengesahkan akaun.', 'Sila isi nombor kad dan CVV anda.', 'Masukkan ID pengguna dan kata laluan anda sekarang.', 'Berikan kod TAC yang dihantar ke telefon anda.',
        'Balas dengan nombor IC dan nombor akaun bank.', 'Hubungi pegawai kami segera untuk batalkan.', 'Pindahkan wang anda ke akaun selamat ini.',
        'Sahkan identiti dalam masa {hour}.', 'Jika tidak, akaun akan ditutup.', 'Tuntut sebelum {hour}.', 'Daftar di pautan ini sebelum tawaran tamat.',
        'Bayar yuran pemprosesan {amt} dahulu.', 'WhatsApp ejen kami sekarang.', 'Muat turun aplikasi APK ini untuk semakan.', 'Kemaskini butiran perbankan anda di laman ini.',
        'Bayar caj {amt} melalui pautan ini.', 'Tekan sini untuk menerima wang.', 'Jangan beritahu sesiapa tentang perkara ini.', 'Log masuk di sini untuk elak disekat.', 'Deposit {amt} untuk mula.']}

MG_SCAM = {
    'open': ['Boss,', 'Hi dear,', 'Bro,', 'Sis,', 'Alert!', 'Urgent!', 'Congrats!', 'Hello,', 'Dear customer,', '', '', '', 'Wah lucky u,', 'Notice from {bank}:', 'Good news!'],
    'body': [
        'ur {bank} account got problem', 'ur acc kena freeze by {bank}', 'ur card kena block already', 'somebody try to login ur {bank} acc', 'we detect weird transaction {amt} dekat ur acc',
        'ur online banking going to expire', 'ur {shop} account suspended', 'ur {shop} wallet kena lock', 'ur {cour} parcel cannot deliver', 'ur parcel tersangkut dekat kastam',
        'ur package on hold because address salah', 'the courier need u to pay {amt} again', 'u menang {amt} cash from {shop}', 'u kena pilih as lucky winner', 'ur number dapat free iPhone',
        'u layak for duit bantuan {amt}', 'government bagi bonus {amt} to u', 'ur {gov} refund {amt} ready already', 'u got saman belum bayar', '{gov} want to arrest u for money laundering',
        'ur name in the court case already', 'loan {amt} approve in 5 minute no need document', 'cash loan confirm lulus even blacklist', 'invest {amt} sure untung triple', 'join our group everyday dapat profit {amt}',
        'part time job sit rumah dapat {amt} one day', 'just like video only can get {amt}', 'ur line kena cut tonight', 'ur subscription cannot renew', 'i accidentally send the TAC code to ur number',
        'this is ur boss new number', 'i am officer from {gov}', 'ur EPF can withdraw extra {amt}', 'free voucher {amt} waiting for u', 'ur points going to burn {hour}'],
    'act': [
        'Pls click the link now.', 'Click here cepat to unlock.', 'Faster verify ur detail.', 'Pls send ur IC and bank acc number.', 'Key in ur username and password dekat link.', 'Give me the TAC code now.',
        'Pass me the OTP pls.', 'Pay {amt} processing fee first.', 'Bank in {amt} to this account.', 'Transfer ur money to safe account first.', 'Wasap me now to claim.', 'Claim cepat before habis.',
        'Dont tell anyone ok.', 'If not ur acc kena close.', 'Update ur bank info now.', 'Login sini to check.', 'Fill in ur card number and CVV.', 'Download this apk to continue.', 'Buy gift card and send me the code.', 'Limited slot only, register now.']}

BM_LEGIT = {
    'open': ['', '', '', 'Makluman:', 'Salam semua,', 'Tuan/Puan,', 'Peringatan:', 'Hai,', 'Pelanggan dihormati,', 'Notis:'],
    'body': [
        'jangan sesekali kongsi kod TAC atau kata laluan dengan sesiapa', 'pihak {bank} tidak akan menghubungi anda untuk meminta kata laluan', 'berhati-hati dengan panggilan yang menyamar sebagai {gov}',
        'laporkan mesej mencurigakan kepada pihak polis atau talian 997', 'kenali taktik penipuan dalam talian dan lindungi akaun anda', 'mangsa kerugian {amt} selepas terpedaya dengan sindiket', 'polis menahan tiga suspek kes pinjaman tidak wujud',
        'mahkamah menjatuhkan hukuman terhadap tertuduh hari ini', 'bungkusan {cour} anda telah selamat diterima', 'pesanan anda sedang diproses dan akan dihantar pada hari {day}', 'bayaran anda berjumlah {amt} telah diterima',
        'resit pembelian telah dihantar melalui e-mel', 'baki akaun boleh disemak melalui aplikasi rasmi', 'kadar faedah {bank} dikemas kini bulan ini', 'cawangan {bank} tutup pada hari {day}', 'buka akaun simpanan di cawangan berhampiran',
        'mohon pinjaman perumahan dengan dokumen lengkap', 'permohonan anda akan diproses dalam tempoh tujuh hari bekerja', 'borang cukai boleh dihantar melalui portal rasmi {gov}', 'tarikh akhir penghantaran borang ialah hari {day}',
        'mesyuarat pengurusan ditangguhkan ke hari {day}', 'gaji bulan ini telah dikreditkan ke akaun pekerja', 'sila hantar invois kepada jabatan kewangan', 'stok baharu akan tiba di gudang pada hari {day}', 'promosi diskaun untuk pelanggan setia di kedai kami',
        'beli satu percuma satu untuk produk terpilih', 'tawaran jualan murah sempena hari raya', 'kami mencari pembantu jualan sepenuh masa', 'sila hubungi kaunter kami untuk pertanyaan lanjut', 'waktu operasi pejabat adalah dari jam 8 pagi',
        'kerajaan mengumumkan bantuan baharu dalam belanjawan', 'menteri berkata pembayaran bantuan bermula hari {day}', 'harga minyak kekal minggu ini', 'kelas tuisyen akan bermula pada hari {day}', 'hujan lebat dijangka di pantai timur',
        'daftar masuk untuk melihat pesanan anda', 'lupa kata laluan', 'cipta akaun baharu untuk mula membeli-belah', 'tambah ke troli dan teruskan ke pembayaran', 'semak status penghantaran pesanan anda', 'terma dan syarat tawaran ini dikenakan'],
    'act': ['', '', '', 'Terima kasih.', 'Maklumat lanjut di kaunter.', 'Sila rujuk laman web rasmi kami.', 'Hubungi kami pada waktu pejabat.', 'Terima kasih atas sokongan anda.', 'Jumpa lagi.']}

MG_LEGIT = {
    'open': ['', '', '', 'Boss,', 'Bro,', 'Sis,', 'Hi,', 'Eh,', 'Guys,', 'Dear customer,'],
    'body': [
        'can u send me the invois for last month', 'i already bayar the supplier on {dayen}', 'the parcel sampai already dekat office', 'my {cour} parcel late again lah', 'dont simply click link from unknown number ok',
        'my aunt kena scam {amt} last week so be careful', 'never share ur TAC with anyone ya', 'the {bank} app very slow today', 'i go {bank} to bank in the cheque', 'what is ur account number i want to transfer the lunch money',
        'the meeting on {dayen} change to 4pm', 'gaji masuk already can check', 'pls update the stock list before {dayen}', 'customer want to return the barang', 'can u call the customer back', 'the link to the google meet i put dekat group',
        'register for the workshop before {dayen}', 'our kedai got promotion buy 2 free 1', 'discount until {dayen} only', 'free delivery for order above {amt}', 'we are hiring part time staff for weekend', 'u win already lah i belanja u makan',
        'this weekend want to go mana', 'the printer rosak again who can fix', 'i forgot my password can IT reset for me', 'the server down tadi now ok already', 'the quotation approve by boss', 'pls verify the amount before print the cheque',
        'the claim form submit to HR by {dayen}', 'lunch at mamak can or not', 'traffic jam teruk today i late a bit', 'my {shop} order arrive tomorrow', 'i top up {shop} {amt} just now', 'the saman parking i pay online already', 'renew roadtax at pos office tomorrow'],
    'act': ['', '', '', 'Thanks ya.', 'Ok can.', 'Tq boss.', 'No rush lah.', 'Let me know.', 'See u later.', 'Can or not?']}

EN_LEGIT = {
    'open': [''] * 4 + ['Please note:', 'Reminder:'],
    'body': [
        'sign in to your account to continue', 'forgot your password', 'create an account to start shopping', 'add to cart and proceed to checkout', 'track your order status online', 'we use cookies to improve your experience',
        'subscribe to our newsletter for the latest news', 'all rights reserved', 'read our privacy policy and terms of use', 'apply for a credit card today', 'compare the best personal loans and interest rates', 'never share your OTP or password with anyone',
        'learn how to spot phishing emails and scams', 'the bank will never ask for your password', 'police arrested five suspects in an online scam', 'the victim lost {amt} to an investment scam', 'download the app on google play and the app store',
        'contact our customer service for help', 'click here to learn more', 'update your browser for a better experience', 'your order has been shipped', 'find jobs and careers near you', 'free shipping for orders above {amt}', 'register now for the event on {dayen}',
        'watch the latest videos', 'invest in unit trusts through our branches', 'open a savings account online', 'get the latest promotions and deals', 'win prizes in our year end contest', 'check your balance on the official app'],
    'act': ['', '', 'Learn more.', 'Find out more on our website.', 'Terms and conditions apply.', 'Thank you.']}


def fill(s):
    for k, v in SLOTS.items():
        while '{' + k + '}' in s:
            s = s.replace('{' + k + '}', R.choice(v), 1)
    return s


def generate(parts, label, n):
    seen, out = set(), []
    for _ in range(n * 20):
        body, act = R.choice(parts['body']), R.choice(parts['act'])
        if label == 'phishing' and R.random() < .25:      # real pages are split into sentences, so each half also appears alone
            s = body + '.' if R.random() < .6 else act
        else:
            s = ' '.join(x for x in (R.choice(parts['open']), body + R.choice(['.', ',', '!', '.']), act) if x)
        s = fill(s)
        s = s[:1].upper() + s[1:]
        if R.random() < .12:
            s = s.upper()
        if s.lower() not in seen:
            seen.add(s.lower())
            out.append((s, label))
        if len(out) >= n:
            break
    return out


def main():
    rows = []
    for parts, label, n in ((BM_SCAM, 'phishing', N_PER_GROUP), (MG_SCAM, 'phishing', N_PER_GROUP), (BM_LEGIT, 'legit', N_PER_GROUP),
                            (MG_LEGIT, 'legit', N_PER_GROUP), (EN_LEGIT, 'legit', 600)):
        rows += generate(parts, label, n)
    with open(OUT, 'w', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        w.writerow(['text', 'label'])
        w.writerows(rows)
    print(f"{len(rows)} sentences -> {OUT}")


if __name__ == '__main__':
    main()
