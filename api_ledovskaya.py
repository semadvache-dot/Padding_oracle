from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


from dvizhok_padding_oracle import LaboratoriyaPaddingOracle


prilozhenie = FastAPI(
    title="Визуализатор Padding Oracle       0В52 Ледовская.А.А.",
    version="0.1.0",
    docs_url="/ledovskaya/docs",
    redoc_url="/ledovskaya/redoc",
)


laboratoriya = LaboratoriyaPaddingOracle()



class ZaprosShifrovaniya(BaseModel):
    otkrytyy_tekst: str = Field(..., min_length=1, max_length=256)



class OtvetShifrovaniya(BaseModel):
    iv_hex: str
    shifrotekst_hex: str
    metka_mac: str



class ZaprosAtaki(BaseModel):
    iv_hex: str
    shifrotekst_hex: str
    encrypt_then_mac: bool = False
    metka_mac: str | None = None



@prilozhenie.post("/ledovskaya/shifrovat", response_model=OtvetShifrovaniya)
def zashifrovat_soobshchenie(zapros: ZaprosShifrovaniya) -> OtvetShifrovaniya:
    # Шифрую текст в AES-CBC + PKCS#7 и возвращаю данные в HEX.
    iv, shifrotekst, metka_mac = laboratoriya.zashifrovat_cbc(zapros.otkrytyy_tekst.encode("utf-8"))
    return OtvetShifrovaniya(
        iv_hex=iv.hex(),
        shifrotekst_hex=shifrotekst.hex(),
        metka_mac=metka_mac,
    )



@prilozhenie.post("/ledovskaya/ataka-padding-oracle")
def zapustit_simulyatsiyu_ataki(zapros: ZaprosAtaki) -> dict:
    # Запускаю атаку или проверку защиты Encrypt-then-MAC.
    try:
        iv = bytes.fromhex(zapros.iv_hex)
        shifrotekst = bytes.fromhex(zapros.shifrotekst_hex)
    except ValueError as oshibka:
        raise HTTPException(
            status_code=400,
            detail="Некорректный HEX в iv_hex или shifrotekst_hex.",
        ) from oshibka


    try:
        return laboratoriya.zapustit_ataku(
            iv,
            shifrotekst,
            encrypt_then_mac=zapros.encrypt_then_mac,
            metka_mac=zapros.metka_mac,
        )
    except ValueError as oshibka:
        raise HTTPException(status_code=400, detail=str(oshibka)) from oshibka