@echo off

echo CHECK slh_dsa_sha2_128f  X509
openssl x509 -text -noout -in slh_dsa_sha2_128f_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_128f_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_128f_pub.pem


echo CHECK slh_dsa_sha2_128s  X509
openssl x509 -text -noout -in slh_dsa_sha2_128s_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_128s_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_128s_pub.pem

echo CHECK slh_dsa_sha2_192f  X509
openssl x509 -text -noout -in slh_dsa_sha2_192f_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_192f_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_192f_pub.pem

echo CHECK slh_dsa_sha2_192s  X509
openssl x509 -text -noout -in slh_dsa_sha2_192s_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_192s_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_192s_pub.pem

echo CHECK slh_dsa_sha2_256f  X509
openssl x509 -text -noout -in slh_dsa_sha2_256f_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_256f_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_256f_pub.pem

echo CHECK slh_dsa_sha2_256s  X509
openssl x509 -text -noout -in slh_dsa_sha2_256s_cert.crt
echo CHECK dilithium2  PrivateKey
openssl pkey -text -noout -in slh_dsa_sha2_256s_priv.pem
echo CHECK dilithium2  PublicKey
openssl pkey -text -noout -pubin -in slh_dsa_sha2_256s_pub.pem

