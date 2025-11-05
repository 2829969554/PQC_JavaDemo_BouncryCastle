@echo off

set "CHECKALL_LOG=checkall.log"
set "CHECKRESULT_TXT=checkresult.txt"

    echo === CHECK START %DATE% %TIME% ===
    openssl version
    echo.

    :: Checking slh_dsa_sha2_128f
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_128f ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_128f] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_128f_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_128f] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_128f_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_128f] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_128f_priv.pem -pubout -inform PEM -outform DER ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_128f] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )
    echo.

    :: Repeat for other certificates and keys
    :: Checking slh_dsa_sha2_128s
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_128s ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_128s] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_128s_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_128s] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_128s_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_128s] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_128s_priv.pem -pubout -inform PEM -outform DER  ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_128s] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )

    :: Checking slh_dsa_sha2_192f
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_192f ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_192f] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_192f_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_192f] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_192f_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_192f] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_192f_priv.pem -pubout -inform PEM -outform DER ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_192f] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )
    echo.

    :: Repeat for other certificates and keys
    :: Checking slh_dsa_sha2_192s
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_192s ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_192s] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_192s_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_192s] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_192s_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_192s] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_192s_priv.pem -pubout -inform PEM -outform DER  ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_192s] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )

    :: Checking slh_dsa_sha2_256f
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_256f ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_256f] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_256f_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_256f] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_256f_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_256f] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_256f_priv.pem -pubout -inform PEM -outform DER ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_256f] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )
    echo.

    :: Repeat for other certificates and keys
    :: Checking slh_dsa_sha2_256s
    echo ---------------------------------------------
    echo   Checking slh_dsa_sha2_256s ...
    echo ---------------------------------------------
    echo [slh_dsa_sha2_256s] Extracting Certificate Public Key Hash
    for /f "tokens=*" %%a in ('openssl x509 -in slh_dsa_sha2_256s_cert.crt -pubkey -noout ^| openssl pkey -pubin -outform DER ^| openssl dgst -sha256') do set CERT_HASH=%%a
    echo CERT_HASH = %CERT_HASH%

    echo [slh_dsa_sha2_256s] Extracting Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_256s_pub.pem -pubin -outform DER ^| openssl dgst -sha256') do set PUB_HASH=%%a
    echo PUB_HASH = %PUB_HASH%

    echo [slh_dsa_sha2_256s] Extracting Private Key ¡ú Public Key Hash
    for /f "tokens=*" %%a in ('openssl pkey -in slh_dsa_sha2_256s_priv.pem -pubout -inform PEM -outform DER  ^| openssl dgst -sha256') do set PRIV_PUB_HASH=%%a
    echo PRIV_PUB_HASH = %PRIV_PUB_HASH%

    echo [slh_dsa_sha2_256s] Match result:
    if "%CERT_HASH%"=="%PUB_HASH%" if "%PUB_HASH%"=="%PRIV_PUB_HASH%" (
        echo   - Certificate ? PublicKey     OK
        echo   - Certificate ? PrivateKey    OK
        echo   - PublicKey  ? PrivateKey     OK
    ) else (
        echo   - Certificate ? PublicKey     NOT OK
        echo   - Certificate ? PrivateKey    NOT OK
        echo   - PublicKey  ? PrivateKey     NOT OK
    )
	
