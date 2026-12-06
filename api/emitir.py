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

PRECIO_UNITARIO_NEZA = 299.00

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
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

            # 1. Construcción del XML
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

            # 2. Cálculo del Hash SHA-256 del XML
            sha256_hex = hashlib.sha256(xml_bytes).hexdigest()

            # 3. Cargar privada.key desde la variable de entorno de Vercel
            private_pem = os.environ.get("PRIVATE_KEY_PEM", "").replace("\\n", "\n")
            if not private_pem:
                raise ValueError("Falta configurar la variable de entorno PRIVATE_KEY_PEM")

            private_key = serialization.load_pem_private_key(
                private_pem.encode("utf-8"),
                password=None
            )

            # 4. Firmar el XML con RSA + SHA-256
            signature_bytes = private_key.sign(
                xml_bytes,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            signature_b64 = base64.b64encode(signature_bytes).decode("utf-8")

            response_data = {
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
            }

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps(response_data).encode("utf-8"))

        except Exception as e:
            self.send_response(500)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": False, "error": str(e)}).encode("utf-8"))