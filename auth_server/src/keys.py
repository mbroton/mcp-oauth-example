import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

from jwcrypto import jwk


@dataclass
class KeyPair:
    key_id: str
    private_jwk: jwk.JWK
    public_jwk: jwk.JWK
    created_at_epoch: int


class KeyManager:
    def __init__(self) -> None:
        self._active: Optional[KeyPair] = None
        self._by_kid: Dict[str, KeyPair] = {}

    def ensure_active_rsa_key(self) -> KeyPair:
        if self._active is None:
            self._active = self._generate_new_rsa_keypair()
            self._by_kid[self._active.key_id] = self._active
        return self._active

    def _generate_new_rsa_keypair(self) -> KeyPair:
        kid = str(uuid.uuid4())
        private_key = jwk.JWK.generate(
            kty="RSA", size=2048, kid=kid, use="sig", alg="RS256"
        )
        public_key = jwk.JWK.from_json(private_key.export_public())
        return KeyPair(
            key_id=kid,
            private_jwk=private_key,
            public_jwk=public_key,
            created_at_epoch=int(time.time()),
        )

    def get_public_jwks(self) -> Dict[str, Any]:
        keys = []
        if not self._by_kid:
            self.ensure_active_rsa_key()
        for kp in self._by_kid.values():
            pub_dict = kp.public_jwk.export(as_dict=True)
            assert isinstance(pub_dict, dict)
            pub_dict["kid"] = kp.key_id
            pub_dict["use"] = "sig"
            pub_dict["alg"] = "RS256"
            keys.append(pub_dict)
        return {"keys": keys}

    def get_private_key_for_kid(self, kid: str) -> Optional[jwk.JWK]:
        kp = self._by_kid.get(kid)
        return kp.private_jwk if kp else None

    def get_active_private_key(self) -> jwk.JWK:
        return self.ensure_active_rsa_key().private_jwk

    def get_active_kid(self) -> str:
        return self.ensure_active_rsa_key().key_id


key_manager = KeyManager()
