@echo off
set "LOG=checkAll.log"
(
  echo === CHECK START %DATE% %TIME% ===
  openssl version

  echo.
  echo [dilithium2] X509
  openssl x509 -text -noout -in dilithium2_cert.crt

  echo.
  echo [dilithium2] PrivateKey
  openssl pkey -text -noout -in dilithium2_private_key.pem

  echo.
  echo [dilithium2] PublicKey
  openssl pkey -text -noout -pubin -in dilithium2_public_key.pem

  echo.
  echo [dilithium3] X509
  openssl x509 -text -noout -in dilithium3_cert.crt

  echo.
  echo [dilithium3] PrivateKey
  openssl pkey -text -noout -in dilithium3_private_key.pem

  echo.
  echo [dilithium3] PublicKey
  openssl pkey -text -noout -pubin -in dilithium3_public_key.pem

  echo.
  echo [dilithium5] X509
  openssl x509 -text -noout -in dilithium5_cert.crt

  echo.
  echo [dilithium5] PrivateKey
  openssl pkey -text -noout -in dilithium5_private_key.pem

  echo.
  echo [dilithium5] PublicKey
  openssl pkey -text -noout -pubin -in dilithium5_public_key.pem

  echo === CHECK END %DATE% %TIME% ===
) > "%LOG%" 2>&1

echo 已生成 "%LOG%"


setlocal ENABLEDELAYEDEXPANSION

set "LOG=checkResult.log"

(
  echo === CHECK START %DATE% %TIME% ===
  openssl version
  echo.

  for %%A in (2 3 5) do (
    echo ---------------------------------------------
    echo   Checking Dilithium%%A ...
    echo ---------------------------------------------

    echo.
    echo [Dilithium%%A] Extracting Certificate Public Key Hash
    for /f "tokens=2 delims==" %%H in ('openssl x509 -in dilithium%%A_cert.crt -pubkey -noout ^| openssl pkey -pubin -pubout -outform DER ^| openssl sha256') do (
        set CERT_HASH=%%H
    )
    echo CERT_HASH = !CERT_HASH!

    echo [Dilithium%%A] Extracting Public Key Hash
    for /f "tokens=2 delims==" %%H in ('openssl pkey -pubin -in dilithium%%A_public_key.pem -pubout -outform DER ^| openssl sha256') do (
        set PUB_HASH=%%H
    )
    echo PUB_HASH  = !PUB_HASH!

    echo [Dilithium%%A] Extracting Private Key → Public Key Hash
    for /f "tokens=2 delims==" %%H in ('openssl pkey -in dilithium%%A_private_key.pem -pubout -outform DER ^| openssl sha256') do (
        set PRIV_PUB_HASH=%%H
    )
    echo PRIV_PUB_HASH = !PRIV_PUB_HASH!

    echo.
    echo [Dilithium%%A] Match result:
    if "!CERT_HASH!"=="!PUB_HASH!" (
        echo   - Certificate ? PublicKey     OK
    ) else (
        echo   - Certificate ? PublicKey     FAIL
    )

    if "!CERT_HASH!"=="!PRIV_PUB_HASH!" (
        echo   - Certificate ? PrivateKey    OK
    ) else (
        echo   - Certificate ? PrivateKey    FAIL
    )

    if "!PUB_HASH!"=="!PRIV_PUB_HASH!" (
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - PublicKey  ? PrivateKey     FAIL
    )

    echo.
  )

  echo === CHECK END %DATE% %TIME% ===
) > "%LOG%" 2>&1

echo 已生成 "%LOG%"
echo.

