#include <WiFi.h>
#include <PubSubClient.h>
#include <esp_system.h>
#include <time.h>
#include <autentica.h>
#include <criptografa.h>
#include <decifra.h>
#include <verifica.h>

// Credenciais
const char* ssid = "teleco2k25";
const char* password = "teleco2k25";

const char* mqtt_broker = "192.168.30.51";
const int mqtt_port = 1883;
const char* mqtt_username = "Tizcheus";
const char* mqtt_password = "AEMT408107";
const char* topic_uplink = "satelite/comando";
const char* topic_downlink = "satelite/sensor";

WiFiClient espClient; //Objeto de conexão de rede (TCP/IP) via Wi-Fi
PubSubClient client(espClient); //Cliente MQTT que usa o espClient como transporte para chamar ".connect(), .publish(), .subscribe()"

const char* satellite_id = "Sat-TEZM";
String uplinkNonces[128];
int uplinkNonceCount = 0;
String uplinkTimestamp = "";

String randomNonce() {
    unsigned char bytes[16];
    for (int i = 0; i < 16; i++) {
        bytes[i] = static_cast<unsigned char>(esp_random() & 0xFF);
    }
    String nonce = "";
    for (int i = 0; i < 16; i++) {
        if (bytes[i] < 16) nonce += "0";
        nonce += String(bytes[i], HEX);
    }
    nonce.toLowerCase();
    return nonce;
}

bool nonceWasSeen(const String& nonce) {
    for (int i = 0; i < uplinkNonceCount; i++) {
        if (uplinkNonces[i] == nonce) return true;
    }
    return false;
}

void rememberNonce(const String& nonce) {
    if (uplinkNonceCount < 128) {
        uplinkNonces[uplinkNonceCount++] = nonce;
    } else {
        for (int i = 0; i < 127; i++) uplinkNonces[i] = uplinkNonces[i + 1];
        uplinkNonces[127] = nonce;
    }
}

void reconnect(); 
void onUplinkMessage(char* topic, byte* payload, unsigned int length); // Declara função de callback: recebe os parâmetros sem devolver valor

//Inicializa Serial, conecta Wi-Fi, atribui aleatoriedade, configura o cliente MQTT e o callback, e chama a reconexão
void setup() {
    Serial.begin(115200);

    WiFi.begin(ssid, password);
    Serial.print("Conectando ao Wi-Fi");
    while (WiFi.status() != WL_CONNECTED) {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nConectado ao Wi-Fi!");

    randomSeed(esp_random()); //Com esp_random() (gerador aleatório do ESP32) garante uma sequência diferente a cada boot
    configTime(0, 0, "pool.ntp.org");

    client.setServer(mqtt_broker, mqtt_port);
    client.setCallback(onUplinkMessage); //onUplinkMessage: função chamada pelo PubSubClient sempre que chegar mensagem num tópico assinado
    reconnect();
}

//Mantém a conexão MQTT viva e processa as mensagens recebidas
void loop() {
    if (!client.connected()) {
        reconnect();
    }
    client.loop();
    delay(10);
}

//Realiza a sequência de tarefas de recepção completa
void onUplinkMessage(char* topic, byte* payload, unsigned int length) { //Callback chamada pelo PubSubClient a cada mensagem recebida que apenas decifra, verifica ou publica respostas
    if (String(topic) != topic_uplink) {
        return;
    }

    String payloadHex;
    payloadHex.reserve(length); //Reserva o espaço para os "length" bytes que virão, evitando realocações repetidas no loop
    for (unsigned int i = 0; i < length; i++) {
        payloadHex += static_cast<char>(payload[i]); //Converte os bytes brutos recebidos em caracteres e monta a string hexadecimal a ser decifrada em decifra()
    }

    //Confere se a criptografia bate
    String mensagemDecifrada;
    if (!decifra(payloadHex.c_str(), mensagemDecifrada)) {
        Serial.println("Uplink rejeitado: falha na descriptografia.");
        return;
    }

    //Confere se o HMAC bate
    String comando;
    if (!verifica(mensagemDecifrada, comando)) {
        Serial.println("Uplink rejeitado: HMAC inválido.");
        return;
    }

    int primeiroSeparador = comando.indexOf('|');
    int segundoSeparador = comando.indexOf('|', primeiroSeparador + 1);
    if (primeiroSeparador <= 0 || segundoSeparador <= primeiroSeparador + 1) {
        Serial.println("Uplink rejeitado: formato incompleto.");
        return;
    }

    String codigo = comando.substring(0, primeiroSeparador);
    String nonce = comando.substring(primeiroSeparador + 1, segundoSeparador);
    String timestamp = comando.substring(segundoSeparador + 1);
    if (nonce.length() != 32 || timestamp.length() == 0) {
        Serial.println("Uplink rejeitado: nonce ou timestamp inválido.");
        return;
    }
    if (nonceWasSeen(nonce)) {
        Serial.println("Uplink rejeitado: replay detectado.");
        return;
    }
    for (size_t i = 0; i < timestamp.length(); i++) {
        if (timestamp[i] < '0' || timestamp[i] > '9') {
            Serial.println("Uplink rejeitado: timestamp inválido.");
            return;
        }
    }

    time_t agora = time(nullptr);
    if (agora > 1600000000) {
        long timestampRecebido = timestamp.toInt();
        long diferenca = labs((long)agora - timestampRecebido);
        if (diferenca > 10) {
            Serial.println("Uplink rejeitado: timestamp fora da janela.");
            return;
        }
    }
    rememberNonce(nonce);
    uplinkTimestamp = timestamp;

    //Uplink: APP envia o modo que quer receber
    String sensor;
    String valor;
    if (codigo == "1") {
        sensor = "TC";
        valor = String(random(0, 41)); //Temperatura simulada entre 0 e 40 °C
    } else if (codigo == "2") {
        sensor = "RUV";
        valor = String(random(0, 101)); //O valor vai de 0 a 100
    } else if (codigo == "3") {
        sensor = "BAT";
        valor = String(random(0, 101)); //O valor vai de 0 a 100
    } else {
        Serial.println("Uplink rejeitado: comando desconhecido.");
        return;
    }

    String mensagem = String(satellite_id) + ":" + sensor + ":" + valor;
    if (mensagem.length() > 16) {
        Serial.println("Resposta rejeitada: payload útil excede 16 bytes.");
        return;
    }

    //O identificador do transmissor faz parte dos dados autenticados pelo HMAC.
    Serial.print("Comando autenticado: ");
    Serial.println(codigo);
    Serial.print("Valor simulado: ");
    Serial.println(mensagem);

    String nonceResposta = randomNonce();
    String timestampResposta = uplinkTimestamp;
    if (timestampResposta.length() == 0) {
        time_t agoraResposta = time(nullptr);
        if (agoraResposta > 1600000000) {
            timestampResposta = String((unsigned long)agoraResposta);
        } else {
            timestampResposta = String((unsigned long)(millis() / 1000));
        }
    }
    String conteudoAutenticado =
        mensagem + "|" + nonceResposta + "|" + timestampResposta;
    String hmac = autentica(conteudoAutenticado.c_str());
    String mensagemComHmac = conteudoAutenticado + "|" + hmac;
    String payloadCriptografado = criptografa(mensagemComHmac.c_str());

    if (client.publish(topic_downlink, payloadCriptografado.c_str())) {
        Serial.print("Resposta publicada em ");
        Serial.println(topic_downlink);
    } else {
        Serial.println("Falha ao publicar resposta de downlink.");
    }
}

//Autentica no broker, assina o tópico de uplink e tenta reconectar caso falhe.
void reconnect() {
    while (!client.connected()) {
        Serial.print("Conectando ao Broker MQTT...");
        String client_id = "esp32-client-" + String(WiFi.macAddress());
        if (client.connect(client_id.c_str(), mqtt_username, mqtt_password)) {
            Serial.println("Conectado!");
            if (!client.subscribe(topic_uplink)) {
                Serial.println("Falha ao assinar o tópico uplink.");
            }
        } else {
            Serial.print("Falha, rc=");
            Serial.print(client.state());
            Serial.println(" Tentando Reconexão!");
            delay(5000);
        }
    }
}
