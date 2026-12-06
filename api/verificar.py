from http.server import BaseHTTPRequestHandler
import json
import os
import base64
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))

            xml_b64 = body.get("xmlBase64", "")
            sig_b64 = body.get("sigBase64", "")

            xml_bytes = base64.b64decode(xml_b64)
            sig_bytes = base64.b64decode(sig_b64)
            sha256_calculado = hashlib.sha256(xml_bytes).hexdigest()

            # Leer publica.pem desde public/publica.pem
            ruta_pub = os.path.join(os.path.dirname(__file__), "..", "public", "publica.pem")
            with open(ruta_pub, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())

            # Verificar firma (idéntico a openssl dgst -sha256 -verify publica.pem)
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
                "sha256": sha256_calculado if 'sha256_calculado' in locals() else ""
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