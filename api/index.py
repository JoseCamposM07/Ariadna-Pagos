from http.server import BaseHTTPRequestHandler
import json
import os
import hashlib
import base64
import random
from datetime import datetime
from xml.sax.saxutils import escape
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

PRECIO_UNITARIO_NEZA = 299.00


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        ruta = self.path.rstrip("/")
        if ruta == "/api/emitir":
            self._emitir()
        elif ruta == "/api/verificar":
            self._verificar()
        else:
            self._responder(404, {"ok": False, "error": f"Ruta no encontrada: {self.path}"})

    def _emitir(self):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))

            cliente = escape(str(body.get("cliente", "Cliente General")).strip())
            correo = escape(str(body.get("correo", "cliente@ejemplo.com")).strip())
            cantidad = max(1, int(body.get("cantidad", 1)))
            referencia = escape(str(body.get("referencia", "REF-0000")).strip())

            total = round(PRECIO_UNITARIO_NEZA * cantidad, 2)
            folio = f"FAC-{datetime.now().strftime('%Y%m%d')}-{random.randint(100, 999)}"
            fecha_emision = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            xml_content = f"""
            <?xml version="1.0" encoding="UTF-8"?>
            <Factura>
                <Aviso>DOCUMENTO DE PRUEBA SIN VALIDEZ FISCAL</Aviso>
                <NumeroFactura>{folio}</NumeroFactura>
                <FechaEmision>{fecha_emision}</FechaEmision>
                <ReferenciaPago>{referencia}</ReferenciaPago>
                <Emisor>Ariadna Labs</Emisor>
                <Cliente>{cliente}</Cliente>
                <CorreoCliente>{correo}</CorreoCliente>
                <Producto>Neza</Producto>
                <Cantidad>{cantidad}</Cantidad>
                <PrecioUnitario>{PRECIO_UNITARIO_NEZA:.2f}</PrecioUnitario>
                <PrecioTotal>{total:.2f}</PrecioTotal>
                <Moneda>MXN</Moneda>
                <FormaPago>Transferencia electronica (SPEI simulado)</FormaPago>
                <EstadoPago>Pagado</EstadoPago>
            </Factura>
            """

            xml_bytes = xml_content.encode("utf-8")
            sha256_hex = hashlib.sha256(xml_bytes).hexdigest()

            private_pem = os.environ.get("PRIVATE_KEY_PEM", "").strip()
            if not private_pem:
                raise ValueError("Falta configurar la variable de entorno PRIVATE_KEY_PEM")

            # Si no empieza con -----BEGIN, asumimos que viene codificada en Base64
            if not private_pem.startswith("-----BEGIN"):
                key_bytes = base64.b64decode(private_pem)
            else:
                key_bytes = private_pem.replace("\\n", "\n").encode("utf-8")

            try:
                private_key = serialization.load_pem_private_key(
                    key_bytes,
                    password=None
                )
            except Exception as key_err:
                primer_linea = key_bytes.decode("utf-8", errors="ignore").splitlines()[:1]
                raise ValueError(f"Error cargando llave (bytes={len(key_bytes)}, inicio={primer_linea}): {key_err}")

            private_key = serialization.load_pem_private_key(
                key_bytes,
                password=None
            )

            signature_bytes = private_key.sign(
                xml_bytes,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            signature_b64 = base64.b64encode(signature_bytes).decode("utf-8")

            self._responder(200, {
                "ok": True,
                "folio": folio,
                "fecha": fecha_emision,
                "emisor": "Ariadna Labs",
                "cliente": cliente,
                "correo": correo,
                "producto": "Neza",
                "cantidad": cantidad,
                "precioUnitario": f"{PRECIO_UNITARIO_NEZA:.2f}",
                "precioTotal": f"{total:.2f}",
                "referencia": referencia,
                "sha256": sha256_hex,
                "xmlContent": xml_content,
                "signatureBase64": signature_b64
            })

        except Exception as e:
            self._responder(500, {"ok": False, "error": str(e)})

    def _verificar(self):
        sha256_calculado = ""
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))

            xml_b64 = body.get("xmlBase64", "")
            sig_b64 = body.get("sigBase64", "")

            xml_bytes = base64.b64decode(xml_b64)
            sig_bytes = base64.b64decode(sig_b64)
            sha256_calculado = hashlib.sha256(xml_bytes).hexdigest()

            ruta_pub = os.path.join(os.path.dirname(__file__), "..", "public", "publica.pem")
            with open(ruta_pub, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())

            public_key.verify(
                sig_bytes,
                xml_bytes,
                padding.PKCS1v15(),
                hashes.SHA256()
            )

            self._responder(200, {
                "valida": True,
                "mensaje": "Verified OK: La firma digital es auténtica y el documento XML no ha sido alterado.",
                "sha256": sha256_calculado
            })

        except InvalidSignature:
            self._responder(200, {
                "valida": False,
                "mensaje": "Verification Failure: La firma NO corresponde al documento. El XML fue alterado o la firma es inválida.",
                "sha256": sha256_calculado
            })
        except Exception as e:
            self._responder(400, {
                "valida": False,
                "mensaje": f"Error al procesar los archivos: {str(e)}"
            })

    def _responder(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))