"""Process and object relations from scoped sensor observations."""
from dataclasses import dataclass
from pathlib import Path

from lab.dataset_v2.experimental_text_similarity import normalise_description
from lab.dataset_v2.io_utils import sha256_file

SCOPES = {
    "same_observed_process": ("pid", "start_ticks"),
    "same_observed_session": ("audit_namespace", "audit_session"),
    "same_observed_socket": ("network_namespace", "socket_cookie"),
    "same_observed_file": ("volume", "file_identity", "file_generation"),
}


def present(value):
    return (type(value) is int and value > 0) or (isinstance(value,str) and bool(value) and value == value.strip())


def compare(left, right, keys, prefix=""):
    if not all(present(left.get(k)) and left.get(k)==right.get(k) for k in ("host","boot")):
        return None
    if any(not present(left.get(k)) or not present(right.get(prefix+k)) for k in keys):
        return None
    return int(all(left[k]==right[prefix+k] for k in keys))


def directed(left,right,keys,prefix):
    match=compare(left,right,keys,prefix)
    a,b=(x.get("observed_ns") for x in (left,right))
    return None if match is None or any(type(t) is not int or t<=0 for t in (a,b)) else int(match and a<=b)


def relations(left,right):
    """Missing scope is unavailable. Identity equality is not a verified membership."""
    result={name:compare(left,right,keys) for name,keys in SCOPES.items()}
    result["observed_parent_of"]=directed(left,right,SCOPES["same_observed_process"],"parent_")
    result["observed_writer_of"]=directed(left,right,SCOPES["same_observed_process"],"writer_")
    return result


@dataclass(frozen=True)
class TextProfile:
    vocabulary_cap: int = 4096
    ngram_range: tuple = (1, 2)
    fit_partition: str = "development"
    normalize_input: str = "description-only"

    def descriptions(self,left,right,markers=()):
        return tuple(normalise_description(x,markers) for x in (left,right))


def validate_text_artifacts(artifact, tokenizer, model_sha256, tokenizer_sha256, dimension):
    """Verify prospective local encoder assets without instantiating an encoder."""
    if type(dimension) is not int or dimension <= 0:
        raise ValueError("invalid pinned encoder dimension")
    for path,expected in ((artifact,model_sha256),(tokenizer,tokenizer_sha256)):
        if sha256_file(Path(path)) != expected:
            raise ValueError("text artifact hash mismatch")
