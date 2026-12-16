# Importações de bibliotecas
import hashlib
import hmac
import os
import queue
import threading
import tkinter as tk
import time
from datetime import datetime
from tkinter import messagebox, ttk

import paho.mqtt.client as mqtt
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Credenciais e Configurações
BROKER_HOST = "192.168.30.51"
BROKER_PORT = 1883
TOPIC_DOWNLINK = "satelite/sensor"
TOPIC_UPLINK = "satelite/comando"
BROKER_USERNAME = "Tizcheus"
BROKER_PASSWORD = "AEMT408107"
SECRET_KEY_AES = b"0123456789abcdef"
SECRET_KEY_HMAC = b"uniaoflasantians"
SATELLITE_ID = "Sat-TEZM"
MAX_PAYLOAD_BYTES = 16
MAX_REPLAY_CACHE = 1024
MAX_TIMESTAMP_SKEW_SECONDS = 10
MENSAGENS_RECEBIDAS = set()

# Criação e Processamento de Payloads
def criar_payload_uplink(comando):
    if comando not in {"1", "2", "3"}:
        raise ValueError("Comandos: 1 (Temp. ºC), 2 (Radiação UV) ou 3 (Bateria).") #Raise

    if len(comando.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError("O comando excede o limite de 16 bytes.")

    nonce = os.urandom(16).hex()
    timestamp = str(int(time.time()))
    autenticado = f"{comando}|{nonce}|{timestamp}".encode("utf-8")
    hmac_hex = hmac.new(
        SECRET_KEY_HMAC, autenticado, hashlib.sha256
    ).hexdigest()
    mensagem_autenticada = f"{comando}|{nonce}|{timestamp}|{hmac_hex}".encode("utf-8")
    iv = os.urandom(16)

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    dados_com_padding = (
        padder.update(mensagem_autenticada) + padder.finalize()
    )
    cipher = Cipher(
        algorithms.AES(SECRET_KEY_AES),
        modes.CBC(iv),
        backend=default_backend(),
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(dados_com_padding) + encryptor.finalize()
    payload = iv + ciphertext
    return hmac_hex, payload.hex()


def processar_payload(payload_recebido):
    resultado = {
        "payload_recebido": "",
        "conteudo_decifrado": "",
        "mensagem": "",
        "tipo_mensagem": "",
        "comando": "",
        "decifragem_valida": False,
        "hmac_recebido": "",
        "hmac_calculado": "",
        "hmac_valido": False,
        "origem": "",
        "origem_valida": None,
        "payload_util_tamanho": None,
        "payload_util_valido": False,
        "sensor": "",
        "valor": "",
        "nonce": "",
        "timestamp": "",
        "replay": False,
        "erro": "",
    }

    try:
        if isinstance(payload_recebido, bytes):
            payload_hex = payload_recebido.decode("utf-8").strip()
        else:
            payload_hex = str(payload_recebido).strip()
        resultado["payload_recebido"] = payload_hex
        payload_bytes = bytes.fromhex(payload_hex)

        if not payload_hex or len(payload_hex) % 32 != 0:
            raise ValueError("O payload não contém blocos AES completos.")
        if len(payload_bytes) < 32:
            raise ValueError("O payload não contém IV e ciphertext.")

        cipher = Cipher(
            algorithms.AES(SECRET_KEY_AES),
            modes.CBC(payload_bytes[:16]),
            backend=default_backend(),
        )
        decryptor = cipher.decryptor()
        dados_com_padding = decryptor.update(payload_bytes[16:]) + decryptor.finalize()

        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        dados_decifrados = unpadder.update(dados_com_padding) + unpadder.finalize()
        texto_completo = dados_decifrados.decode("utf-8")
        resultado["conteudo_decifrado"] = texto_completo
        resultado["decifragem_valida"] = True

        partes_formatadas = texto_completo.rsplit("|", 3)
        if len(partes_formatadas) == 4:
            mensagem, nonce, timestamp, hmac_recebido_hex = partes_formatadas
        else:
            mensagem, hmac_recebido_hex = texto_completo.rsplit(":", 1)
            nonce = ""
            timestamp = ""

        hmac_recebido = bytes.fromhex(hmac_recebido_hex)
        if len(hmac_recebido) != hashlib.sha256().digest_size:
            raise ValueError("O HMAC recebido deve conter exatamente 32 bytes.")
        if nonce and len(nonce) != 32:
            raise ValueError("O nonce recebido deve conter exatamente 16 bytes.")
        if nonce:
            try:
                timestamp_num = int(timestamp)
            except ValueError as erro:
                raise ValueError("O timestamp recebido é inválido.") from erro
            autenticado = f"{mensagem}|{nonce}|{timestamp}"
            skew = abs(int(time.time()) - timestamp_num)
            if skew > MAX_TIMESTAMP_SKEW_SECONDS:
                raise ValueError(
                    f"Timestamp fora da janela aceita (+/-{MAX_TIMESTAMP_SKEW_SECONDS}s)."
                )
        else:
            autenticado = mensagem

        hmac_calculado = hmac.new(
            SECRET_KEY_HMAC,
            autenticado.encode("utf-8"),
            hashlib.sha256,
        ).digest()

        resultado["mensagem"] = mensagem
        resultado["hmac_recebido"] = hmac_recebido.hex().upper()
        resultado["hmac_calculado"] = hmac_calculado.hex().upper()
        resultado["hmac_valido"] = hmac.compare_digest(
            hmac_calculado, hmac_recebido
        )
        resultado["nonce"] = nonce
        resultado["timestamp"] = timestamp
        resultado["replay"] = bool(nonce) and nonce in MENSAGENS_RECEBIDAS
        if resultado["replay"]:
            resultado["erro"] = "Replay detectado: nonce já recebido."
        elif resultado["hmac_valido"]:
            if nonce:
                MENSAGENS_RECEBIDAS.add(nonce)
                if len(MENSAGENS_RECEBIDAS) > MAX_REPLAY_CACHE:
                    MENSAGENS_RECEBIDAS.clear()
                    MENSAGENS_RECEBIDAS.add(nonce)

        tamanho_payload = len(mensagem.encode("utf-8"))
        resultado["payload_util_tamanho"] = tamanho_payload
        resultado["payload_util_valido"] = tamanho_payload <= MAX_PAYLOAD_BYTES

        if not resultado["payload_util_valido"]:
            resultado["erro"] = (
                f"Payload útil excede o limite de {MAX_PAYLOAD_BYTES} bytes "
                f"({tamanho_payload} recebidos)."
            )
        elif resultado["hmac_valido"]:
            if mensagem in {"1", "2", "3"}:
                resultado["tipo_mensagem"] = "comando uplink"
                resultado["comando"] = mensagem
            else:
                partes = mensagem.split(":")
                if len(partes) == 3:
                    resultado["tipo_mensagem"] = "telemetria downlink"
                    resultado["origem"] = partes[0]
                    resultado["origem_valida"] = partes[0] == SATELLITE_ID
                    if resultado["origem_valida"]:
                        resultado["sensor"] = partes[1]
                        resultado["valor"] = partes[2]
                    else:
                        resultado["erro"] = (
                            f"Transmissor não autorizado: {partes[0]!r}; "
                            f"origem exigida: {SATELLITE_ID}."
                        )
                else:
                    resultado["origem_valida"] = False
                    resultado["erro"] = (
                        "Formato inválido: esperado comando 1/2/3 ou "
                        "transmissor:sensor:valor."
                    )

    except (ValueError, UnicodeDecodeError) as erro:
        resultado["erro"] = str(erro)

    resultado["valido"] = (
        resultado["decifragem_valida"]
        and resultado["hmac_valido"]
        and resultado["payload_util_valido"]
        and (
            (
                resultado["tipo_mensagem"] == "comando uplink"
                and bool(resultado["nonce"])
                and bool(resultado["timestamp"])
            )
            or (
                resultado["tipo_mensagem"] == "telemetria downlink"
                and resultado["origem_valida"] is True
            )
        )
        and not resultado["replay"]
    )
    return resultado


class MonitorMQTT:
    def __init__(self, janela):
        self.janela = janela
        self.janela.title("Monitor de Segurança MQTT")
        self.janela.geometry("1100x700")
        self.janela.minsize(850, 560)

        self.eventos = queue.Queue()
        self.cliente = None
        self.conectando = False
        self.registros = {}

        self._criar_interface()
        self.janela.after(100, self._processar_eventos)
        self.janela.protocol("WM_DELETE_WINDOW", self._fechar)

    def _criar_interface(self):
        estilo = ttk.Style()
        estilo.configure("Titulo.TLabel", font=("Segoe UI", 16, "bold"))
        estilo.configure("Status.TLabel", font=("Segoe UI", 10, "bold"))

        principal = ttk.Frame(self.janela, padding=16)
        principal.pack(fill="both", expand=True)
        ttk.Label(
            principal, text="Monitor de Segurança MQTT", style="Titulo.TLabel"
        ).pack(anchor="w", pady=(0, 12))

        conexao = ttk.LabelFrame(principal, text="Conexão com o broker", padding=10)
        conexao.pack(fill="x", pady=(0, 10))

        self.host = self._campo(conexao, "Broker", 0, 0, BROKER_HOST, 24)
        self.porta = self._campo(conexao, "Porta", 0, 2, str(BROKER_PORT), 8)
        self.topico_downlink = self._campo(
            conexao, "Tópico downlink", 0, 4, TOPIC_DOWNLINK, 24
        )
        self.topico_uplink = self._campo(
            conexao, "Tópico uplink", 0, 6, TOPIC_UPLINK, 24
        )
        self.usuario = self._campo(
            conexao, "Usuário MQTT", 1, 0, BROKER_USERNAME, 24
        )
        self.senha = self._campo(
            conexao, "Senha MQTT", 1, 2, BROKER_PASSWORD, 24, show="*"
        )

        self.botao_conectar = ttk.Button(
            conexao, text="Conectar", command=self.conectar
        )
        self.botao_conectar.grid(row=3, column=4, sticky="w", padx=6, pady=(8, 0))
        self.botao_desconectar = ttk.Button(
            conexao,
            text="Desconectar",
            command=self.desconectar,
            state="disabled",
        )
        self.botao_desconectar.grid(row=3, column=5, sticky="w", padx=6, pady=(8, 0))

        uplink = ttk.LabelFrame(principal, text="Comando para o satélite", padding=10)
        uplink.pack(fill="x", pady=(0, 10))
        ttk.Label(uplink, text="Modo:").grid(row=0, column=0, sticky="w")
        self.modo = ttk.Combobox(
            uplink,
            state="readonly",
            width=18,
            values=("1 - TC", "2 - RUV", "3 - BAT"),
        )
        self.modo.current(0)
        self.modo.grid(row=0, column=1, sticky="w", padx=6)
        self.botao_enviar = ttk.Button(
            uplink,
            text="Enviar comando",
            command=self.enviar_comando,
            state="disabled",
        )
        self.botao_enviar.grid(row=0, column=2, sticky="w", padx=6)
        self.status_uplink = ttk.Label(
            uplink, text="Conecte-se para enviar comandos."
        )
        self.status_uplink.grid(row=0, column=3, sticky="w", padx=6)
        self.ultimo_uplink = tk.Text(
            uplink, height=3, wrap="word", state="disabled", font=("Consolas", 8)
        )
        self.ultimo_uplink.grid(
            row=1, column=0, columnspan=4, sticky="ew", pady=(8, 0)
        )
        uplink.grid_columnconfigure(3, weight=1)

        publicacao = ttk.LabelFrame(
            principal, text="Publicar mensagem em tópico autorizado", padding=10
        )
        publicacao.pack(fill="x", pady=(0, 10))
        self.topico_publicacao = self._campo(
            publicacao, "Tópico destino", 0, 0, "", 32
        )
        self.mensagem_publicacao = self._campo(
            publicacao, "Mensagem (texto UTF-8)", 0, 2, "", 48
        )
        self.botao_publicar = ttk.Button(
            publicacao,
            text="Publicar mensagem",
            command=self.publicar_mensagem,
            state="disabled",
        )
        self.botao_publicar.grid(row=1, column=4, sticky="w", padx=6, pady=(2, 0))
        self.status_publicacao = ttk.Label(
            publicacao, text="Conecte-se para publicar mensagens."
        )
        self.status_publicacao.grid(
            row=2, column=0, columnspan=5, sticky="w", padx=6, pady=(6, 0)
        )

        self.status = ttk.Label(
            principal, text="Desconectado", style="Status.TLabel", foreground="#666667"
        )
        self.status.pack(anchor="w", pady=(0, 10))

        paineis = ttk.PanedWindow(principal, orient="horizontal")
        paineis.pack(fill="both", expand=True)
        painel_mensagens = ttk.Frame(paineis, padding=(0, 0, 8, 0))
        painel_detalhes = ttk.Frame(paineis)
        paineis.add(painel_mensagens, weight=1)
        paineis.add(painel_detalhes, weight=2)

        ttk.Label(painel_mensagens, text="Mensagens recebidas (RX)").pack(
            anchor="w", pady=(0, 6)
        )
        self.lista = ttk.Treeview(
            painel_mensagens,
            columns=("hora", "topico", "resultado"),
            show="headings",
            selectmode="browse",
        )
        self.lista.heading("hora", text="Horário")
        self.lista.heading("topico", text="Tópico")
        self.lista.heading("resultado", text="Validação")
        self.lista.column("hora", width=75, stretch=False)
        self.lista.column("topico", width=160)
        self.lista.column("resultado", width=95, stretch=False)
        barra_lista = ttk.Scrollbar(
            painel_mensagens, orient="vertical", command=self.lista.yview
        )
        self.lista.configure(yscrollcommand=barra_lista.set)
        self.lista.pack(side="left", fill="both", expand=True)
        barra_lista.pack(side="right", fill="y")
        self.lista.bind("<<TreeviewSelect>>", self._selecionar_mensagem)

        ttk.Label(painel_detalhes, text="Dados transmitidos/recebidos").pack(
            anchor="w", pady=(0, 6)
        )
        self.detalhes = tk.Text(
            painel_detalhes,
            wrap="word",
            state="disabled",
            font=("Consolas", 9),
        )
        barra_detalhes = ttk.Scrollbar(
            painel_detalhes, orient="vertical", command=self.detalhes.yview
        )
        self.detalhes.configure(yscrollcommand=barra_detalhes.set)
        self.detalhes.pack(side="left", fill="both", expand=True)
        barra_detalhes.pack(side="right", fill="y")
        self._definir_detalhes(
            "Informe as credenciais MQTT e conecte-se ao broker para receber "
            "as mensagens publicadas."
        )

    @staticmethod
    def _campo(pai, rotulo, linha, coluna, valor, largura, show=None):
        ttk.Label(pai, text=rotulo).grid(
            row=linha * 2, column=coluna, sticky="w", padx=6
        )
        campo = ttk.Entry(pai, width=largura, show=show)
        campo.insert(0, valor)
        campo.grid(
            row=linha * 2 + 1,
            column=coluna,
            sticky="ew",
            padx=6,
            pady=(2, 0),
        )
        pai.grid_columnconfigure(coluna, weight=1)
        return campo

    def conectar(self):
        if self.cliente is not None or self.conectando:
            return

        host = self.host.get().strip()
        topico_downlink = self.topico_downlink.get().strip()
        topico_uplink = self.topico_uplink.get().strip()
        usuario = self.usuario.get().strip()
        senha = self.senha.get()
        try:
            porta = int(self.porta.get().strip())
            if not 1 <= porta <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Dados inválidos", "Informe uma porta entre 1 e 65535.")
            return

        if (
            not host
            or not topico_downlink
            or not topico_uplink
            or not usuario
            or not senha
        ):
            messagebox.showerror(
                "Dados obrigatórios",
                "Informe o broker, os dois tópicos, o usuário e a senha MQTT.",
            )
            return

        try:
            if hasattr(mqtt, "CallbackAPIVersion"):
                cliente = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
            else:
                cliente = mqtt.Client()
            cliente.username_pw_set(usuario, senha)
            cliente.user_data_set((topico_downlink, topico_uplink))
            cliente.on_connect = self._ao_conectar
            cliente.on_connect_fail = self._falha_conexao
            cliente.on_disconnect = self._ao_desconectar
            cliente.on_message = self._ao_receber

            self.cliente = cliente
            self.topico_uplink_conectado = topico_uplink
            self.conectando = True
            self.botao_conectar.configure(state="disabled")
            self.status.configure(text="Conectando...", foreground="#9a6700")
            cliente.connect_async(host, porta, keepalive=60)
            cliente.loop_start()
        except (OSError, ValueError, RuntimeError) as erro:
            self.cliente = None
            self.conectando = False
            self.botao_conectar.configure(state="normal")
            self.status.configure(text="Falha na conexão", foreground="#b42318")
            messagebox.showerror("Falha na conexão", str(erro))

    def enviar_comando(self):
        if self.cliente is None or self.conectando:
            return

        codigo = self.modo.get().split(" - ", 1)[0]
        topico = self.topico_uplink_conectado
        try:
            hmac_hex, payload = criar_payload_uplink(codigo)
            informacao = self.cliente.publish(topico, payload=payload, qos=0)
        except (OSError, ValueError, RuntimeError) as erro:
            self.status_uplink.configure(text=f"Falha ao enviar: {erro}")
            return

        if informacao.rc != mqtt.MQTT_ERR_SUCCESS:
            self.status_uplink.configure(
                text=f"Falha ao publicar o comando (código {informacao.rc})."
            )
            return

        self.status_uplink.configure(
            text=f"Comando {codigo} publicado em {topico}."
        )
        self._definir_uplink(
            f"Comando: {codigo}\n"
            f"HMAC-SHA256: {hmac_hex}\n"
            f"Payload AES-CBC (hex): {payload}"
        )

    def publicar_mensagem(self):
        if self.cliente is None or self.conectando:
            self.status_publicacao.configure(
                text="Conecte-se ao broker antes de publicar."
            )
            return

        topico = self.topico_publicacao.get().strip()
        mensagem = self.mensagem_publicacao.get()
        if not topico:
            self.status_publicacao.configure(text="Informe o tópico destino.")
            return
        if "+" in topico or "#" in topico:
            self.status_publicacao.configure(
                text="O tópico de publicação não pode conter curingas + ou #."
            )
            return
        if not mensagem:
            self.status_publicacao.configure(text="Digite uma mensagem para publicar.")
            return

        try:
            informacao = self.cliente.publish(
                topico, payload=mensagem.encode("utf-8"), qos=0
            )
        except (OSError, ValueError, RuntimeError) as erro:
            self.status_publicacao.configure(
                text=f"Falha ao publicar: {erro}"
            )
            return

        if informacao.rc != mqtt.MQTT_ERR_SUCCESS:
            self.status_publicacao.configure(
                text=f"Falha ao publicar (código {informacao.rc})."
            )
            return

        self.status_publicacao.configure(
            text=f"Mensagem encaminhada para publicação em {topico}."
        )

    def desconectar(self):
        cliente = self.cliente
        if cliente is None:
            return
        self.cliente = None
        self.conectando = False
        threading.Thread(
            target=self._encerrar_cliente, args=(cliente,), daemon=True
        ).start()
        self.botao_conectar.configure(state="normal")
        self.botao_desconectar.configure(state="disabled")
        self.botao_enviar.configure(state="disabled")
        self.botao_publicar.configure(state="disabled")
        self.status.configure(text="Desconectado", foreground="#666666")

    def _encerrar_cliente(self, cliente):
        try:
            cliente.disconnect()
        except (OSError, ValueError, RuntimeError) as erro:
            self.eventos.put(("status", f"Erro ao desconectar: {erro}"))
        try:
            cliente.loop_stop()
        except (OSError, ValueError, RuntimeError) as erro:
            self.eventos.put(("status", f"Erro ao encerrar o cliente: {erro}"))

    def _ao_conectar(self, cliente, userdata, flags, codigo, propriedades=None):
        falha = getattr(codigo, "is_failure", None)
        if falha is None:
            falha = int(codigo) != 0
        if falha:
            self.eventos.put(("status", f"Conexão recusada pelo broker: {codigo}"))
            return

        topico_downlink, topico_uplink = userdata
        resultado, _ = cliente.subscribe(topico_downlink)
        if resultado != mqtt.MQTT_ERR_SUCCESS:
            self.eventos.put(
                ("status", f"Falha ao assinar o tópico {topico_downlink}.")
            )
            return
        if topico_uplink and topico_uplink != topico_downlink:
            resultado, _ = cliente.subscribe(topico_uplink)
            if resultado != mqtt.MQTT_ERR_SUCCESS:
                self.eventos.put(
                    ("status", f"Falha ao assinar o tópico {topico_uplink}.")
                )
                return
        self.eventos.put(("conectado", (topico_downlink, topico_uplink)))

    def _falha_conexao(self, cliente, userdata):
        self.eventos.put(("status", "Não foi possível conectar ao broker."))

    def _ao_desconectar(
        self, cliente, userdata, flags=None, codigo=None, propriedades=None
    ):
        if self.cliente is cliente:
            self.eventos.put(("desconectado", "Conexão com o broker encerrada."))

    def _ao_receber(self, cliente, userdata, mensagem):
        resultado = processar_payload(mensagem.payload)
        registro = {
            "hora": datetime.now().strftime("%H:%M:%S"),
            "topico": mensagem.topic,
            "resultado": resultado,
        }
        if not resultado["valido"]:
            self.eventos.put(("rejeitada", (resultado, registro)))
            return

        self.eventos.put(("mensagem", registro))

    def _processar_eventos(self):
        while True:
            try:
                tipo, dados = self.eventos.get_nowait()
            except queue.Empty:
                break

            if tipo == "conectado":
                self.conectando = False
                self.status.configure(
                    text=f"Conectado. RX: {dados[0]} | TX: {dados[1]}",
                    foreground="#16803c",
                )
                self.botao_desconectar.configure(state="normal")
                self.botao_enviar.configure(state="normal")
                self.botao_publicar.configure(state="normal")
            elif tipo == "desconectado":
                self._atualizar_desconexao(dados)
            elif tipo == "status":
                cliente = self.cliente
                self.cliente = None
                self.conectando = False
                if cliente is not None:
                    threading.Thread(
                        target=self._encerrar_cliente,
                        args=(cliente,),
                        daemon=True,
                    ).start()
                self.status.configure(text=dados, foreground="#b42318")
                self.botao_conectar.configure(state="normal")
                self.botao_desconectar.configure(state="disabled")
                self.botao_enviar.configure(state="disabled")
                self.botao_publicar.configure(state="disabled")
            elif tipo == "rejeitada":
                resultado, registro = dados
                origem = resultado["origem"] or "não identificada"
                detalhe = resultado["erro"] or "falha nas verificações de segurança"
                self.status.configure(
                    text=f"Mensagem rejeitada: {origem} — {detalhe}",
                    foreground="#b42318",
                )
                self._adicionar_mensagem(registro)
                self._mostrar_rejeicao(resultado)
            elif tipo == "mensagem":
                self._adicionar_mensagem(dados)

        self.janela.after(100, self._processar_eventos)

    def _atualizar_desconexao(self, texto):
        cliente = self.cliente
        self.cliente = None
        self.conectando = False
        if cliente is not None:
            threading.Thread(
                target=self._encerrar_cliente, args=(cliente,), daemon=True
            ).start()
        self.status.configure(text=texto, foreground="#666667")
        self.botao_conectar.configure(state="normal")
        self.botao_desconectar.configure(state="disabled")
        self.botao_enviar.configure(state="disabled")
        self.botao_publicar.configure(state="disabled")

    def _adicionar_mensagem(self, registro):
        resultado = registro["resultado"]
        estado = "VÁLIDO" if resultado["valido"] else "INVÁLIDO"
        item = self.lista.insert(
            "", 0, values=(registro["hora"], registro["topico"], estado)
        )
        self.registros[item] = registro
        self.lista.selection_set(item)
        self.lista.see(item)
        self._mostrar_mensagem(registro)

    def _selecionar_mensagem(self, _evento):
        itens = self.lista.selection()
        if itens:
            registro = self.registros.get(itens[0])
            if registro:
                self._mostrar_mensagem(registro)

    def _mostrar_mensagem(self, registro):
        resultado = registro["resultado"]
        linhas = [
            f"Horário: {registro['hora']}",
            f"Tópico: {registro['topico']}",
            "",
            "PAYLOAD RECEBIDO (hex):",
            resultado["payload_recebido"] or "(vazio)",
            "",
            "DECIFRAGEM AES-CBC:",
            "Padding/decodificação válidos: "
            + self._sim_nao(resultado["decifragem_valida"]),
            "Conteúdo decifrado: "
            + (resultado["conteudo_decifrado"] or "(indisponível)"),
            "",
            "AUTENTICAÇÃO HMAC-SHA256:",
            f"Recebido: {resultado['hmac_recebido'] or '(indisponível)'}",
            f"Calculado: {resultado['hmac_calculado'] or '(indisponível)'}",
            "Comparação: " + self._sim_nao(resultado["hmac_valido"]),
            "",
            "IDENTIFICAÇÃO DO TRANSMISSOR:",
            f"Formato da mensagem: {resultado['tipo_mensagem'] or '(não identificado)'}",
            f"Comando: {resultado['comando'] or '(não se aplica)'}",
            f"Origem autenticada: {resultado['origem'] or '(indisponível)'}",
            f"Origem exigida: {SATELLITE_ID}",
            "Origem autorizada: "
            + (
                "NÃO VERIFICADA"
                if resultado["origem_valida"] is None
                else self._sim_nao(resultado["origem_valida"])
            ),
            "Payload útil (bytes): "
            + (
                "NÃO VERIFICADO"
                if resultado["payload_util_tamanho"] is None
                else f"{resultado['payload_util_tamanho']}/{MAX_PAYLOAD_BYTES}"
            ),
            "Limite do payload respeitado: "
            + self._sim_nao(resultado["payload_util_valido"]),
            f"Sensor: {resultado['sensor'] or '(indisponível)'}",
            f"Valor: {resultado['valor'] or '(indisponível)'}",
            f"Nonce: {resultado['nonce'] or '(indisponível)'}",
            f"Timestamp: {resultado['timestamp'] or '(indisponível)'}",
            "Replay detectado: " + self._sim_nao(resultado["replay"]),
            "",
            "Resultado geral: " + ("VÁLIDO" if resultado["valido"] else "INVÁLIDO"),
        ]
        if resultado["erro"]:
            linhas.extend(["", f"Detalhe: {resultado['erro']}"])
        self._definir_detalhes("\n".join(linhas))

    def _mostrar_rejeicao(self, resultado):
        linhas = [
            "MENSAGEM REJEITADA — dados não aceitos.",
            "",
            f"Origem autenticada: {resultado['origem'] or '(não identificada)'}",
            f"Origem exigida: {SATELLITE_ID}",
            "HMAC válido: " + self._sim_nao(resultado["hmac_valido"]),
            "Decifragem válida: "
            + self._sim_nao(resultado["decifragem_valida"]),
            f"Nonce: {resultado['nonce'] or '(indisponível)'}",
            f"Timestamp: {resultado['timestamp'] or '(indisponível)'}",
            "Replay detectado: " + self._sim_nao(resultado["replay"]),
            "Payload útil (bytes): "
            + (
                "NÃO VERIFICADO"
                if resultado["payload_util_tamanho"] is None
                else f"{resultado['payload_util_tamanho']}/{MAX_PAYLOAD_BYTES}"
            ),
            "",
            resultado["erro"] or "Falha nas verificações de segurança.",
        ]
        self._definir_detalhes("\n".join(linhas))

    @staticmethod
    def _sim_nao(valor):
        return "SIM" if valor else "NÃO"

    def _definir_detalhes(self, texto):
        self.detalhes.configure(state="normal")
        self.detalhes.delete("1.0", "end")
        self.detalhes.insert("1.0", texto)
        self.detalhes.configure(state="disabled")

    def _definir_uplink(self, texto):
        self.ultimo_uplink.configure(state="normal")
        self.ultimo_uplink.delete("1.0", "end")
        self.ultimo_uplink.insert("1.0", texto)
        self.ultimo_uplink.configure(state="disabled")

    def _fechar(self):
        if self.cliente is not None:
            threading.Thread(
                target=self._encerrar_cliente,
                args=(self.cliente,),
                daemon=True,
            ).start()
        self.janela.destroy()


if __name__ == "__main__": #Verifica se o script é executado diretamente, cria a janela principal do APP e inicia o loop.
    janela = tk.Tk()
    MonitorMQTT(janela)
    janela.mainloop()
