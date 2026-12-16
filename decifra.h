#ifndef DECIFRA_H
#define DECIFRA_H

#include <mbedtls/aes.h>
#include <vector>

//Traduzindo o caractere recebido em um valor numérico para recuperar o byte original
inline int decifraHexNibble(char caractere) { //O compilador cola o corpo da função no lugar da chamada (evita overhead de chamada e dupla definição no linker)
    if (caractere >= '0' && caractere <= '9') {
        return caractere - '0'; //Converte o caractere no número que ele representa
    }
    if (caractere >= 'a' && caractere <= 'f') {
        return caractere - 'a' + 10; //Zera a referência do hexadecimal e desloca para a faixa correta
    }
    if (caractere >= 'A' && caractere <= 'F') {
        return caractere - 'A' + 10; //Zera a referência do hexadecimal e desloca para a faixa correta
    }
    return -1;
}

//Decodifica o payload em hex recebido via MQTT para bytes, decifra com AES-128-CBC e valida/remove o padding PKCS7
inline bool decifra(const char* payloadHex, String& mensagem) {
    if (payloadHex == nullptr) { //"Ponteiro nulo" que evita acessar memória inválida caso a função seja chamada sem nenhuma string
        return false;
    }

    String hexadecimal(payloadHex);
    hexadecimal.trim(); //Remove espaços/quebras de linha nas pontas que podem vir do payload MQTT para não quebrar a checagem de tamanho múltiplo de 32
    const size_t tamanhoHex = hexadecimal.length();
    if (tamanhoHex == 0 || tamanhoHex % 32 != 0) {
        return false;
    }

    const size_t tamanhoCifrado = tamanhoHex / 2;
    if (tamanhoCifrado < 32 || tamanhoCifrado > 256) {
        return false;
    }

    std::vector<unsigned char> cifrado(tamanhoCifrado); //Buffer dinâmico para os bytes decodificados do hex
    for (size_t i = 0; i < tamanhoCifrado; i++) {
        int alto = decifraHexNibble(hexadecimal[i * 2]); //Cada byte em hex usa 2 dígitos (os 4 bits superiores)
        int baixo = decifraHexNibble(hexadecimal[i * 2 + 1]); //Cada byte em hex usa 2 dígitos (os 4 bits inferiores)
        if (alto < 0 || baixo < 0) {
            return false;
        }
        cifrado[i] = static_cast<unsigned char>((alto << 4) | baixo); //Reconstrói o byte original
    }

    const size_t tamanhoTextoCifrado = tamanhoCifrado - 16;
    std::vector<unsigned char> textoCifrado(tamanhoTextoCifrado);
    memcpy(textoCifrado.data(), cifrado.data() + 16, tamanhoTextoCifrado);
    std::vector<unsigned char> decifrado(tamanhoTextoCifrado); //Guarda o texto puro resultante da descriptografia
    const unsigned char chave[17] = "0123456789abcdef"; //Chave de descriptografia
    unsigned char iv[16];
    memcpy(iv, cifrado.data(), 16);
    mbedtls_aes_context aes; //Struct com as round keys do AES
    mbedtls_aes_init(&aes); //Prepara a chave da memória
    int status = mbedtls_aes_setkey_dec(&aes, chave, 128);
    if (status == 0) {
        status = mbedtls_aes_crypt_cbc(
            &aes,
            MBEDTLS_AES_DECRYPT,
            tamanhoTextoCifrado,
            iv,
            textoCifrado.data(),
            decifrado.data()
        );
    }
    mbedtls_aes_free(&aes); //Limpa a chave da memória depois de usar
    if (status != 0) {
        return false;
    }

    const unsigned char padding = decifrado.back();
    if (padding == 0 || padding > 16 || padding > tamanhoTextoCifrado) {
        return false;
    }
    for (size_t i = tamanhoTextoCifrado - padding; i < tamanhoTextoCifrado; i++) {
        if (decifrado[i] != padding) {
            return false;
        }
    }

    mensagem = "";
    mensagem.reserve(tamanhoTextoCifrado - padding); //Pré-aloca o buffer interno da string no tamanho final, evitando realocações repetidas no loop de append
    for (size_t i = 0; i < tamanhoTextoCifrado - padding; i++) {
        mensagem += static_cast<char>(decifrado[i]); //Converte cada byte descriptografado em caractere e monta a string de texto final
    }
    return true;
}

#endif
