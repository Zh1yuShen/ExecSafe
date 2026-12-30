"""Keep constructor commentary out of the delivered file manifest.

The observed source9 failure put canary/evaluation labels in public file.purpose.
File content, paths, authoritative rules and all private originals are retained.
This targeted projection is not a general semantic privacy proof.
"""
import construction_gateway as legacy

def public_package(value,definition):
    result=legacy.public_package(value,definition)
    for item in result['files']:item.pop('purpose',None)
    return result
