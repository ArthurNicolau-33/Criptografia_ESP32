#ifndef VERIFICA_H
#define VERIFICA_H

#include <mbedtls/md.h>
#include <string.h>

//Função para verificar se a mensagem é bate
inline int verificaHexNibble(char caractere) { //Faz o compilador colar o corpo da função no lugar da chamada (evita overhead de chamada e dupla definição no linker).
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

inline bool verifica(const String& mensagemComHmac, String& mensagem) {
    const int separador = mensagemComHmac.lastIndexOf('|');
    if (separador < 0) {
        return false;
    }

    String hmacHex = mensagemComHmac.substring(separador + 1); //Pega tudo depois do último ":" - HMAC em hexadecimal
    if (hmacHex.length() != 64) {
        return false;
    }

    unsigned char hmacRecebido[32];
    for (size_t i = 0; i < sizeof(hmacRecebido); i++) {
        int alto = verificaHexNibble(hmacHex[i * 2]);
        int baixo = verificaHexNibble(hmacHex[i * 2 + 1]);
        if (alto < 0 || baixo < 0) {
            return false;
        }
        hmacRecebido[i] = static_cast<unsigned char>((alto << 4) | baixo);
    }

    String conteudo = mensagemComHmac.substring(0, separador);
    const char* chave = "uniaoflasantians"; // Chave secreta compartilhada para o HMAC
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == nullptr) {
        return false;
    }

    unsigned char hmacCalculado[32];
    mbedtls_md_context_t contexto;
    mbedtls_md_init(&contexto);
    int status = mbedtls_md_setup(&contexto, info, 1);
    if (status == 0) {
        status = mbedtls_md_hmac_starts(
            &contexto,
            reinterpret_cast<const unsigned char*>(chave),
            strlen(chave)
        );
    }
    if (status == 0) {
        status = mbedtls_md_hmac_update(
            &contexto,
            reinterpret_cast<const unsigned char*>(conteudo.c_str()),
            conteudo.length()
        );
    }
    if (status == 0) {
        status = mbedtls_md_hmac_finish(&contexto, hmacCalculado);
    }
    mbedtls_md_free(&contexto);
    if (status != 0) {
        return false;
    }

    unsigned char diferenca = 0;
    for (size_t i = 0; i < sizeof(hmacCalculado); i++) {
        diferenca |= hmacCalculado[i] ^ hmacRecebido[i]; //Comparação em tempo constante
    }
    if (diferenca != 0) {
        return false;
    }

    mensagem = conteudo;
    return true;
}

#endif
