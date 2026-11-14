# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

from typing import Any, Callable, Dict, Optional, Tuple

_LEGACY_LOWER_LAYERS = {
    "ethertype":    ["Ethernet", "SLLv1", "SLLv2"],
    "ppp_proto":    ["PPP", "PPP2b"],
    "wifi_subtype": ["WiFi"],
    "dsap_ssap":    ["LLC"],
}

_LEGACY_FIELDS = {
    "ethertype":    "ethertype",
    "ppp_proto":    "proto",
    "wifi_subtype": "subtype",
    "dsap_ssap":    "dsap_ssap",
}

def _extract_layer_name(layer_or_parser: Any) -> str:
    """Extract string identifier from a layer class, instance, parser function, or string name."""
    if isinstance(layer_or_parser, str):
        return layer_or_parser
    name = getattr(layer_or_parser, '__name__', '')
    if name.startswith('load_as_') and name.endswith('_layer'):
        # load_as_custom_layer -> CustomLayer / Custom
        core = name[len('load_as_'):-len('_layer')]
        return core
    if hasattr(layer_or_parser, '__name__'):
        return layer_or_parser.__name__
    return layer_or_parser.__class__.__name__

_normalize_layer_name = _extract_layer_name

def _extract_parser_callable(upper: Any) -> Callable:
    """
    Extract a callable parser from upper:
    - If upper has a method load_as_*_layer, use that.
    - If upper is a BaseLayer subclass or callable, wrap/call it.
    """
    if callable(upper):
        for attr in dir(upper):
            if attr.startswith('load_as_') and callable(getattr(upper, attr)):
                return getattr(upper, attr)
        return upper
    return upper


class ProtocolRegistry:
    def __init__(self):
        self.bindings: Dict[str, Dict[Any, dict]] = {
            "ethertype": {},
            "dsap_ssap": {},
            "ppp_proto": {},
            "wifi_subtype": {},
        }
        self.layers: Dict[str, Any] = {}

        self._layer_bindings: Dict[Tuple[str, Tuple[str, ...]], Dict[Tuple[Any, ...], dict]] = {}
        self._payload_fields: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def register(self, *args, **kwargs):
        """
        Register a custom protocol layer. Supports both Scapy-style and legacy signatures:

        Scapy-style:
            register(lower, upper, **fields)
            Example: register(Ethernet, MyProto, ethertype=0x1234)

        Legacy style:
            register(layer_name, parser, binding_type, binding_value, unique_field=None)
            Example: register('MYPROTO', my_parser, 'ethertype', 0x1234)
        """
        if len(args) >= 4 and isinstance(args[2], str) and args[2] in (
            "ethertype", "dsap_ssap", "ppp_proto", "wifi_subtype"
        ):
            layer_name = args[0]
            parser = args[1]
            binding_type = args[2]
            binding_value = args[3]
            unique_field = args[4] if len(args) > 4 else kwargs.get("unique_field")

            if binding_type not in self.bindings:
                self.bindings[binding_type] = {}

            info = {
                'name': layer_name,
                'parser': parser,
                'unique_field': unique_field
            }
            self.bindings[binding_type][binding_value] = info
            self.layers[layer_name] = parser

            field_name = unique_field or binding_type
            if binding_type == "ethertype":
                lower_names = ["Ethernet", "SLLv1", "SLLv2", "Dot3"]
                field_name = "ethertype"
            elif binding_type == "ppp_proto":
                lower_names = ["PPP", "PPP2b"]
                field_name = "proto"
            elif binding_type == "wifi_subtype":
                lower_names = ["WiFi"]
                field_name = "subtype"
            elif binding_type == "dsap_ssap":
                lower_names = ["LLC"]
                field_name = "dsap_ssap"
            else:
                lower_names = [binding_type]

            for lower in lower_names:
                self._add_generic_binding(lower, layer_name, parser, {field_name: binding_value})
            return

        if len(args) < 2:
            raise TypeError("register() requires at least lower and upper layer arguments")

        lower = args[0]
        upper = args[1]

        criteria = dict(kwargs)
        if not criteria and len(args) > 2 and isinstance(args[2], dict):
            criteria = args[2]

        lower_name = _normalize_layer_name(lower)
        upper_name = _normalize_layer_name(upper)
        parser = _extract_parser_callable(upper)

        self._add_generic_binding(lower_name, upper_name, parser, criteria)

        # Also populate legacy bindings if applicable
        for k, v in criteria.items():
            if k == "ethertype" or (lower_name in ("Ethernet", "SLLv1", "SLLv2") and k in ("proto", "ethertype")):
                self.bindings["ethertype"][v] = {'name': upper_name, 'parser': parser, 'unique_field': k}
            elif k in ("ppp_proto", "proto") and lower_name in ("PPP", "PPP2b"):
                self.bindings["ppp_proto"][v] = {'name': upper_name, 'parser': parser, 'unique_field': k}
            elif k in ("wifi_subtype", "subtype") and lower_name in ("WiFi"):
                self.bindings["wifi_subtype"][v] = {'name': upper_name, 'parser': parser, 'unique_field': k}
            elif k == "dsap_ssap" or (lower_name == "LLC" and k == "dsap_ssap"):
                self.bindings["dsap_ssap"][v] = {'name': upper_name, 'parser': parser, 'unique_field': k}

        self.layers[upper_name] = parser

    def _add_generic_binding(self, lower_name: str, upper_name: str, parser: Callable, criteria: Dict[str, Any]):
        sorted_keys = tuple(sorted(criteria.keys()))
        sorted_values = tuple(criteria[k] for k in sorted_keys)

        rule_key = (lower_name, sorted_keys)
        if rule_key not in self._layer_bindings:
            self._layer_bindings[rule_key] = {}

        self._layer_bindings[rule_key][sorted_values] = {
            'name': upper_name,
            'parser': parser,
            'criteria': criteria,
            'lower': lower_name,
            'upper': upper_name
        }
        self._payload_fields[(lower_name, upper_name)] = criteria

    def get_parser(self, *args, **kwargs) -> Optional[dict]:
        """
        Look up parser. Supports both:
        1. Legacy: get_parser('ethertype', 0x1234)
        2. Flexible: get_parser(Ethernet, ethertype=0x1234)
           get_parser('IPv4', proto=200)
           get_parser(TCP, dport=8080)
        """
        if len(args) == 2 and isinstance(args[0], str) and args[0] in self.bindings and not kwargs:
            b_type, b_val = args
            res = self.bindings.get(b_type, {}).get(b_val)
            if res is None and isinstance(b_val, tuple) and len(b_val) == 1:
                res = self.bindings.get(b_type, {}).get(b_val[0])
            return res

        lower = args[0] if len(args) > 0 else kwargs.pop('lower', None)
        lower_name = _normalize_layer_name(lower)

        fields = dict(kwargs)
        if len(args) > 1:
            if isinstance(args[1], dict):
                fields.update(args[1])
            elif len(args) == 2 and not kwargs:
                val = args[1]
                if lower_name in self.bindings:
                    return self.bindings[lower_name].get(val)
                defaults = {
                    'Ethernet': 'ethertype',
                    'SLLv1': 'proto',
                    'SLLv2': 'proto',
                    'IPv4': 'proto',
                    'IPv6': 'proto',
                    'PPP': 'proto',
                    'PPP2b': 'proto',
                    'WiFi': 'subtype',
                    'LLC': 'dsap_ssap'
                }
                if lower_name in defaults:
                    fields[defaults[lower_name]] = val

        for (bound_lower, keys), val_map in self._layer_bindings.items():
            if bound_lower != lower_name:
                continue
            if all(k in fields for k in keys):
                val_tuple = tuple(fields[k] for k in keys)
                if val_tuple in val_map:
                    return val_map[val_tuple]

        # Fallback to legacy bindings
        if lower_name in self.bindings and len(fields) == 1:
            val = next(iter(fields.values()))
            return self.bindings[lower_name].get(val)

        return None

    def get_binding_fields(self, lower: Any, upper: Any) -> Optional[Dict[str, Any]]:
        """Retrieve registered field values when binding lower and upper layers."""
        lower_name = _extract_layer_name(lower).lower()
        upper_name = _extract_layer_name(upper).lower()

        # Try exact or normalized case-insensitive match
        for (l_name, u_name), fields in self._payload_fields.items():
            l_clean = l_name.lower()
            u_clean = u_name.lower()
            if l_clean == lower_name and (
                u_clean == upper_name
                or u_clean.replace("layer", "").replace("parser", "") == upper_name.replace("layer", "").replace("parser", "")
                or u_clean in upper_name
                or upper_name in u_clean
            ):
                return fields
        return None

    def _remove_binding(self, lower_name: str, criteria: Dict[str, Any]) -> bool:
        """Remove one binding and keep every derived store consistent."""
        sorted_keys = tuple(sorted(criteria.keys()))
        sorted_vals = tuple(criteria[k] for k in sorted_keys)
        rule_key = (lower_name, sorted_keys)

        val_map = self._layer_bindings.get(rule_key)
        if not val_map:
            return False
        info = val_map.pop(sorted_vals, None)
        if info is None:
            return False

        if not val_map:
            del self._layer_bindings[rule_key]

        upper_name = info["upper"]

        remaining = None
        for vm in self._layer_bindings.values():
            for rule in vm.values():
                if rule["lower"] == lower_name and rule["upper"] == upper_name:
                    remaining = rule["criteria"]
                    break
            if remaining is not None:
                break
        if remaining is not None:
            self._payload_fields[(lower_name, upper_name)] = remaining
        else:
            self._payload_fields.pop((lower_name, upper_name), None)

        still_used = any(
            rule["upper"] == upper_name
            for vm in self._layer_bindings.values()
            for rule in vm.values()
        )
        if not still_used:
            self.layers.pop(upper_name, None)

        return True

    def unregister(self, *args, **kwargs):
        """Unregister a protocol layer (legacy and Scapy-style signatures)."""

        if (
                len(args) == 2
                and isinstance(args[0], str)
                and args[0] in self.bindings
                and not kwargs
        ):
            b_type, b_val = args
            info = self.bindings[b_type].pop(b_val, None)
            if info is None:
                return

            field = info.get("unique_field") or _LEGACY_FIELDS[b_type]
            criteria = {field: b_val}
            for lower in _LEGACY_LOWER_LAYERS.get(b_type, [b_type]):
                self._remove_binding(lower, criteria)
            return

        if len(args) >= 2:
            lower = args[0]
            criteria = dict(kwargs)
            if not criteria and len(args) > 2 and isinstance(args[2], dict):
                criteria = args[2]

            lower_name = _normalize_layer_name(lower)
            self._remove_binding(lower_name, criteria)

            for k, v in criteria.items():
                if k == "ethertype" or (
                        lower_name in ("Ethernet", "SLLv1", "SLLv2")
                        and k in ("proto", "ethertype")
                ):
                    self.bindings["ethertype"].pop(v, None)
                elif k in ("ppp_proto", "proto") and lower_name in ("PPP", "PPP2b"):
                    self.bindings["ppp_proto"].pop(v, None)
                elif k in ("wifi_subtype", "subtype") and lower_name == "WiFi":
                    self.bindings["wifi_subtype"].pop(v, None)
                elif k == "dsap_ssap" or (lower_name == "LLC" and k == "dsap_ssap"):
                    self.bindings["dsap_ssap"].pop(v, None)

    def clear(self):
        """Clear all bindings (useful for tests)."""
        for k in self.bindings:
            self.bindings[k].clear()
        self.layers.clear()
        self._layer_bindings.clear()
        self._payload_fields.clear()


registry = ProtocolRegistry()

def bind_layer(*args, **kwargs):
    """
    Bind an upper protocol parser/layer to a lower protocol layer based on field criteria.

    Scapy-style examples:
        bind_layer(Ethernet, MyLayer, ethertype=0x1234)
        bind_layer(IPv4, CustomTransport, proto=200)
        bind_layer(TCP, CustomApp, dport=8080)
        bind_layer(UDP, CustomApp, dport=9999)

    Legacy example:
        bind_layer('MYLAYER', my_parser, 'ethertype', 0x1234)
    """
    registry.register(*args, **kwargs)

def bind_layers(*args, **kwargs):
    """Alias for bind_layer, matching Scapy naming conventions."""
    registry.register(*args, **kwargs)