#include <mbedtls/aes.h>
#include <string.h>
#include <esp_system.h>

// Chave de 128 bits (16 bytes) e IV de 16 bytes
const unsigned char key[17] = "0123456789abcdef"; //Chave secreta

String criptStr = ""; // Variável global para guardar a mensagem criptografada

//Cifra as mensagens de saída e realiza o padding (AES-CBC) 
String criptografa(const char* mensagem) {

  String mensagemOriginal = mensagem; //Mensagem selecionada é entregue na função
  int tamanhoOriginal = mensagemOriginal.length(); //Verifica o tamanho

  // Padding PKCS7 simples para ajustar ao múltiplo de 16 bytes
  int tamanhoComPadding = ((tamanhoOriginal + 16) / 16) * 16; //Padding para o payload ser múltiplo de 16
  unsigned char input[tamanhoComPadding]; //Cria o array para a mensagem
  memset(input, 0, tamanhoComPadding); //Limpa o array
  memcpy(input, mensagemOriginal.c_str(), tamanhoOriginal); //Copia os caracteres da mensagem para esse array
  
  // Preenche o padding PKCS7
  unsigned char paddingVal = tamanhoComPadding - tamanhoOriginal; //Padding para ajudar o receptor a saber onde termina a mensagem (olha os bytes adicionados)
  for (int i = tamanhoOriginal; i < tamanhoComPadding; i++) {
    input[i] = paddingVal;
  }

  unsigned char ciphertext[tamanhoComPadding]; //Reserva o array em que o texto criptografado é salvo

  // Cifragem
  mbedtls_aes_context aes; //Cria o contexto de criptografia
  mbedtls_aes_init(&aes); //Inicializa o contexto
  
  // Criptografar
  mbedtls_aes_setkey_enc(&aes, key, 128); //Modo de criptografia com a chave de 128 bits (16 bytes)

  unsigned char iv_enc[16];
  for (int i = 0; i < 16; i++) {
    iv_enc[i] = static_cast<unsigned char>(esp_random() & 0xFF);
  }
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, tamanhoComPadding, iv_enc, input, ciphertext); //Matemática da criptografia 
  mbedtls_aes_free(&aes); //Limpa a memória para liberar os recursos

  Serial.println("--- AES-CBC ---");
  Serial.print("Cifrado (Hex): ");
  criptStr = "";
  for (int i = 0; i < 16; i++) {
    if (iv_enc[i] < 16) criptStr += "0";
    criptStr += String(iv_enc[i], HEX);
  }
  for (int i = 0; i < tamanhoComPadding; i++) {
    if (ciphertext[i] < 16) {
      criptStr += "0"; //Evita que cada byte tenha tamanho variável e o receptor não consiga dividir a string de volta em bytes corretamente
    }
    criptStr += String(ciphertext[i], HEX);
  }
  Serial.println();

  return criptStr; //Retorna string para main
}