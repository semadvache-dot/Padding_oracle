from dataclasses import asdict, dataclass
import hashlib
import hmac
import os
from typing import Any


from Crypto.Cipher import AES


RAZMER_BLOKA = 16



@dataclass
class ShagAtaki:
    nomer_bloka: int
    indeks_bayta: int
    tsel_dopolneniya: int
    kandidat: int
    promezhutochnyy_bayt: int
    vosstanovlennyy_bayt: int
    zaprosuv_k_orakulu_vsego: int



def pkcs7_dopolnit(dannye: bytes, razmer_bloka: int = RAZMER_BLOKA) -> bytes:
    # Добиваю данные до кратности 16 байтам, как описано в отчёте.
    nedostaet = razmer_bloka - (len(dannye) % razmer_bloka)
    if nedostaet == 0:
        nedostaet = razmer_bloka
    return dannye + bytes([nedostaet]) * nedostaet



def pkcs7_snyat_i_proverit(blok: bytes) -> tuple[bool, bytes]:
    # Проверяю корректность хвоста PKCS#7 перед снятием дополнения.
    if not blok:
        return False, b""
    dlina_hvosta = blok[-1]
    if dlina_hvosta == 0 or dlina_hvosta > len(blok):
        return False, b""
    if blok[-dlina_hvosta:] != bytes([dlina_hvosta]) * dlina_hvosta:
        return False, b""
    return True, blok[:-dlina_hvosta]



def xor_baytov(a: bytes, b: bytes) -> bytes:
    # Складываю два блока по модулю 2 (XOR).
    return bytes(x ^ y for x, y in zip(a, b))



class LaboratoriyaPaddingOracle:
    def __init__(self, klyuch: bytes | None = None, klyuch_mac: bytes | None = None) -> None:
        # Генерирую случайные ключи, если я не передала их явно.
        self.klyuch = klyuch or os.urandom(RAZMER_BLOKA)
        self.klyuch_mac = klyuch_mac or os.urandom(32)
        self.schetchik_zaprosov = 0


    def _zashifrovat_blok(self, blok: bytes) -> bytes:
        shifr = AES.new(self.klyuch, AES.MODE_ECB)
        return shifr.encrypt(blok)


    def _rasshifrovat_blok(self, blok: bytes) -> bytes:
        shifr = AES.new(self.klyuch, AES.MODE_ECB)
        return shifr.decrypt(blok)


    def vychislit_metku_etm(self, iv: bytes, shifrotekst: bytes) -> str:
        # Считаю HMAC-SHA256 поверх IV и всего шифротекста (Encrypt-then-MAC).
        return hmac.new(self.klyuch_mac, iv + shifrotekst, hashlib.sha256).hexdigest()


    def zashifrovat_cbc(self, otkrytyy_tekst: bytes, iv: bytes | None = None) -> tuple[bytes, bytes, str]:
        iv = iv or os.urandom(RAZMER_BLOKA)
        dopolnennyy = pkcs7_dopolnit(otkrytyy_tekst, RAZMER_BLOKA)
        bloki = [dopolnennyy[i : i + RAZMER_BLOKA] for i in range(0, len(dopolnennyy), RAZMER_BLOKA)]


        predydushchiy = iv
        bloki_shifra: list[bytes] = []
        for blok in bloki:
            c_i = self._zashifrovat_blok(xor_baytov(blok, predydushchiy))
            bloki_shifra.append(c_i)
            predydushchiy = c_i


        shifrotekst = b"".join(bloki_shifra)
        metka_mac = self.vychislit_metku_etm(iv, shifrotekst)
        return iv, shifrotekst, metka_mac


    def proverit_orakul(
        self,
        predydushchiy_blok: bytes,
        tekushchiy_blok: bytes,
        *,
        encrypt_then_mac: bool = False,
        polnyy_shifr_s_iv: bytes | None = None,
        metka_mac: str | None = None,
    ) -> tuple[bool, str]:
        # Учитываю каждый запрос, как будто он ушёл на сервер-оракул.
        self.schetchik_zaprosov += 1


        if encrypt_then_mac:
            if polnyy_shifr_s_iv is None or metka_mac is None:
                return False, "mac_otklonen_net_konteksta"
            ozhidaemaya = hmac.new(self.klyuch_mac, polnyy_shifr_s_iv, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(ozhidaemaya, metka_mac):
                return False, "mac_otklonen_do_rasshifrovaniya"


        promezhutok = self._rasshifrovat_blok(tekushchiy_blok)
        rasshifrovannyy = xor_baytov(promezhutok, predydushchiy_blok)
        ok, _ = pkcs7_snyat_i_proverit(rasshifrovannyy)
        return ok, ("dopolnenie_ok" if ok else "dopolnenie_nevernoe")


    def zapustit_ataku(
        self,
        iv: bytes,
        shifrotekst: bytes,
        *,
        encrypt_then_mac: bool = False,
        metka_mac: str | None = None,
    ) -> dict[str, Any]:
        if len(iv) != RAZMER_BLOKA or len(shifrotekst) == 0 or len(shifrotekst) % RAZMER_BLOKA != 0:
            raise ValueError("Некорректная длина IV или шифротекста (нужна кратность 16 байтам).")


        self.schetchik_zaprosov = 0
        bloki = [iv] + [shifrotekst[i : i + RAZMER_BLOKA] for i in range(0, len(shifrotekst), RAZMER_BLOKA)]


        vosstanovlennye_bloki: list[bytes] = []
        shagi: list[ShagAtaki] = []


        # Иду по каждому блоку шифротекста и восстанавливаю его байты справа налево.
        for nomer_bloka in range(1, len(bloki)):
            c_pred_ishodnyy = bloki[nomer_bloka - 1]
            c_tek = bloki[nomer_bloka]


            promezhutok_i = bytearray(RAZMER_BLOKA)
            vosstanovlennyy_p = bytearray(RAZMER_BLOKA)


            for indeks in range(RAZMER_BLOKA - 1, -1, -1):
                tsel_dopolneniya = RAZMER_BLOKA - indeks
                poddelnyy_pred = bytearray(RAZMER_BLOKA)


                for k in range(indeks + 1, RAZMER_BLOKA):
                    poddelnyy_pred[k] = promezhutok_i[k] ^ tsel_dopolneniya


                naydennyy_kandidat: int | None = None
                for kandidat in range(256):
                    poddelnyy_pred[indeks] = kandidat


                    kontekst_bloki = list(bloki)
                    kontekst_bloki[nomer_bloka - 1] = bytes(poddelnyy_pred)
                    polnyy_s_iv = b"".join(kontekst_bloki)


                    ok, prichina = self.proverit_orakul(
                        bytes(poddelnyy_pred),
                        c_tek,
                        encrypt_then_mac=encrypt_then_mac,
                        polnyy_shifr_s_iv=polnyy_s_iv,
                        metka_mac=metka_mac,
                    )
                    if prichina == "mac_otklonen_do_rasshifrovaniya":
                        return {
                            "ataka_uspeshna": False,
                            "zablokirovano": "encrypt_then_mac",
                            "zaprosuv_k_orakulu": self.schetchik_zaprosov,
                            "vosstanovlennyy_tekst_hex": None,
                            "shagi": [asdict(s) for s in shagi],
                        }


                    if not ok:
                        continue


                    # Проверяю краевой случай 0x02 0x02 вместо 0x01 на последнем байте.
                    if indeks == RAZMER_BLOKA - 1:
                        proverka = bytearray(poddelnyy_pred)
                        proverka[RAZMER_BLOKA - 2] ^= 0x01
                        proverka_bloki = list(bloki)
                        proverka_bloki[nomer_bloka - 1] = bytes(proverka)
                        ok_proverka, _ = self.proverit_orakul(
                            bytes(proverka),
                            c_tek,
                            encrypt_then_mac=encrypt_then_mac,
                            polnyy_shifr_s_iv=b"".join(proverka_bloki),
                            metka_mac=metka_mac,
                        )
                        if not ok_proverka:
                            continue


                    naydennyy_kandidat = kandidat
                    break


                if naydennyy_kandidat is None:
                    raise RuntimeError(f"Я не смогла подобрать байт {indeks} в блоке {nomer_bloka}.")


                promezhutok_i[indeks] = naydennyy_kandidat ^ tsel_dopolneniya
                vosstanovlennyy_p[indeks] = promezhutok_i[indeks] ^ c_pred_ishodnyy[indeks]


                shagi.append(
                    ShagAtaki(
                        nomer_bloka=nomer_bloka,
                        indeks_bayta=indeks,
                        tsel_dopolneniya=tsel_dopolneniya,
                        kandidat=naydennyy_kandidat,
                        promezhutochnyy_bayt=promezhutok_i[indeks],
                        vosstanovlennyy_bayt=vosstanovlennyy_p[indeks],
                        zaprosuv_k_orakulu_vsego=self.schetchik_zaprosov,
                    )
                )


            vosstanovlennye_bloki.append(bytes(vosstanovlennyy_p))


        syroy_tekst = b"".join(vosstanovlennye_bloki)
        ok_snyatie, chistyy_tekst = pkcs7_snyat_i_proverit(syroy_tekst)


        return {
            "ataka_uspeshna": True,
            "zablokirovano": None,
            "pkcs7_snyat_ok": ok_snyatie,
            "zaprosuv_k_orakulu": self.schetchik_zaprosov,
            "vosstanovlennyy_tekst_utf8": chistyy_tekst.decode("utf-8", errors="replace"),
            "vosstanovlennyy_tekst_hex": chistyy_tekst.hex(),
            "kolichestvo_shagov": len(shagi),
            "pervyy_naydennyy_shag": asdict(shagi[0]) if shagi else None,
            "posledniy_naydennyy_shag": asdict(shagi[-1]) if shagi else None,
            "shagi": [asdict(s) for s in shagi],
        }