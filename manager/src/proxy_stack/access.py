"""Per-user node and chain access control with legacy backward compatibility."""


def empty_scope():
    return {"mode": "restricted", "nodes": [], "chains": []}


def full_scope():
    return {"mode": "all"}


def is_unrestricted(name, user):
    if name == "owner":
        return True
    spec = user.get("access")
    if spec is None:
        return True
    return isinstance(spec, dict) and spec.get("mode") == "all"


def validate_users(state):
    nodes = state["nodes"]
    chains = state.get("chains", {})
    for name, user in state["users"].items():
        if not isinstance(user, dict) or not {"uuid", "token"} <= set(user) or not set(user) <= {"uuid", "token", "access"}:
            raise ValueError("invalid user schema in state")
        if "access" not in user:
            continue
        spec = user["access"]
        if not isinstance(spec, dict):
            raise ValueError("invalid user access schema")
        mode = spec.get("mode")
        if name == "owner":
            if spec != {"mode": "all"}:
                raise ValueError("owner access cannot be restricted")
            continue
        if mode == "all":
            if set(spec) != {"mode"}:
                raise ValueError("invalid user access schema")
        elif mode == "restricted":
            if set(spec) != {"mode", "nodes", "chains"}:
                raise ValueError("invalid user access schema")
            granted_nodes, granted_chains = spec["nodes"], spec["chains"]
            if (not isinstance(granted_nodes, list) or not isinstance(granted_chains, list) or
                    any(not isinstance(n, str) for n in granted_nodes) or
                    any(not isinstance(c, str) for c in granted_chains) or
                    len(set(granted_nodes)) != len(granted_nodes) or
                    len(set(granted_chains)) != len(granted_chains)):
                raise ValueError("invalid user access grants")
            for node_id in granted_nodes:
                if node_id not in nodes or not nodes[node_id]["enabled"]:
                    raise ValueError("user references unknown or disabled node")
            for chain_ident in granted_chains:
                if chain_ident not in chains:
                    raise ValueError("user references unknown chain")
        else:
            raise ValueError("invalid user access mode")
    return state


def resolve_node_id(state, node):
    if node is None:
        return None
    for node_id, candidate in state["nodes"].items():
        if candidate is node:
            return node_id
    for node_id, candidate in state["nodes"].items():
        if candidate == node:
            return node_id
    return None


def user_direct_nodes(state, name, user):
    nodes = state["nodes"]
    if is_unrestricted(name, user):
        return {node_id for node_id, node in nodes.items() if node["enabled"]}
    return {node_id for node_id in user["access"]["nodes"] if node_id in nodes and nodes[node_id]["enabled"]}


def user_chains(state, name, user):
    chains = state.get("chains", {})
    if is_unrestricted(name, user):
        return set(chains)
    return {ident for ident in user["access"]["chains"] if ident in chains}


def node_direct_users(state, node_id):
    node = state["nodes"].get(node_id)
    if not node or not node["enabled"]:
        return []
    exit_chains = [ident for ident, chain in state.get("chains", {}).items()
                   if chain["exit"] == node_id and state["nodes"][chain["entry"]]["enabled"]]
    result = []
    for name, user in state["users"].items():
        if node_id in user_direct_nodes(state, name, user):
            result.append(user["uuid"])
            continue
        if exit_chains and any(ident in user_chains(state, name, user) for ident in exit_chains):
            result.append(user["uuid"])
    return result


def chain_users(state, chain_ident):
    if chain_ident not in state.get("chains", {}):
        return []
    return [user["uuid"] for name, user in state["users"].items()
            if chain_ident in user_chains(state, name, user)]


def prune_node(state, node_id):
    for user in state["users"].values():
        spec = user.get("access")
        if isinstance(spec, dict) and spec.get("mode") == "restricted":
            if node_id in spec["nodes"]:
                spec["nodes"] = [n for n in spec["nodes"] if n != node_id]


def prune_chain(state, chain_ident):
    for user in state["users"].values():
        spec = user.get("access")
        if isinstance(spec, dict) and spec.get("mode") == "restricted":
            if chain_ident in spec["chains"]:
                spec["chains"] = [c for c in spec["chains"] if c != chain_ident]


def node_effective_config(state, node_id):
    from . import chains
    node = state["nodes"].get(node_id)
    if not node or not node["enabled"]:
        return None
    return (node["ws_path"], node_direct_users(state, node_id), chains.entry_routes(state, node))


def affected_nodes(before, after):
    changed = set()
    for node_id, node in after["nodes"].items():
        if not node["enabled"]:
            continue
        if node_effective_config(before, node_id) != node_effective_config(after, node_id):
            changed.add(node_id)
    return changed


def describe_user(state, name, user):
    unrestricted = is_unrestricted(name, user)
    return {
        "name": name,
        "access": "all" if unrestricted else "restricted",
        "nodes": sorted(user_direct_nodes(state, name, user)),
        "chains": sorted(user_chains(state, name, user)),
    }


def describe_user_detail(state, name, user):
    unrestricted = is_unrestricted(name, user)
    nodes = [
        {"id": node_id, "name": state["nodes"][node_id]["settings"]["node_name"],
         "publish": state["nodes"][node_id].get("publish", True)}
        for node_id in sorted(user_direct_nodes(state, name, user))
    ]
    chains = [
        {"ident": ident, "name": state["chains"][ident]["name"],
         "entry": state["chains"][ident]["entry"], "exit": state["chains"][ident]["exit"]}
        for ident in sorted(user_chains(state, name, user))
    ]
    return {
        "name": name,
        "access": "all" if unrestricted else "restricted",
        "nodes": nodes,
        "chains": chains,
    }
