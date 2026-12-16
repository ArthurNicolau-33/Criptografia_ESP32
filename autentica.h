#include <mbedtls/md.h>

const char* hmac_key = "uniaoflasantians"; // Chave secreta compartilhada para o HMAC
String hmacStr = "";

//Assina as mensagens de saída com a chave privada (HMAC).
String autentica(const char* mensagem) {
  unsigned char hmacResult[32]; // O SHA-256 gera um hash de 32 bytes (um array em branco para receber o hmac)

  // Configura o contexto do mbedTLS para HMAC-SHA256
  mbedtls_md_context_t ctx; //Área que guarda o estado interno do HMAC entre as chamadas start/update/finish
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256); //“Instruções” que a camada genérica usa para saber que é SHA-256, descrevendo a estrutura do algoritmo

  mbedtls_md_init(&ctx); //Limpa e prepara o ambiente na memória
  mbedtls_md_setup(&ctx, info, 1); // O '1' ativa o modo HMAC

  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)hmac_key, strlen(hmac_key)); // Inicializa o HMAC com a chave secreta
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)mensagem, strlen(mensagem)); // Alimenta o algoritmo com a mensagem para o cálculo do HMAC

  mbedtls_md_hmac_finish(&ctx, hmacResult); //Finaliza o cálculo em bytes e coloca no array criado antes
  mbedtls_md_free(&ctx); //Limpa a memória para uso futuro

  // Exibe a mensagem e o HMAC em formato hexadecimal
  Serial.println("--- HMAC-SHA256 ---");
  Serial.print("Mensagem: ");
  Serial.println(mensagem);
  
  Serial.print("HMAC (Assinatura): ");
  hmacStr = ""; 
  for (int i = 0; i < sizeof(hmacResult); i++) {
    if (hmacResult[i] < 16) {
      hmacStr += "0"; //Evita que cada byte tenha tamanho variável e o receptor não consiga dividir a string de volta em bytes corretamente
    }
    hmacStr += String(hmacResult[i], HEX); // Junta na string
  }
  Serial.println();
  
  return hmacStr; //Retorna string para main
}