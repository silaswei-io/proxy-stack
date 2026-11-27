"""v1.0.0 topology initialization and validation."""
import time
from dataclasses import asdict

from .model import Settings, TOKEN


def ws_path(value):
    if not isinstance(value, str) or not value.startswith('/ws/') or not TOKEN.fullmatch(value[4:]):
        raise ValueError('invalid WebSocket path')
    return value


def initialize(state):
    settings = Settings(**state['settings'])
    state['settings'] = asdict(settings)
    state['generation'] = 1
    state['nodes'] = {}
    if settings.role == 'hub' and settings.local_node:
        state['nodes']['local'] = {
            'settings': asdict(settings), 'ws_path': ws_path(state['ws_path']),
            'enabled': True, 'desired': 1, 'acked': 0, 'ready': False, 'created': time.time(),
        }
    return state


def validate(state):
    if 'nodes' not in state:
        raise ValueError('invalid v1.0.0 topology; initialize a fresh v1.0.0 installation')
    if type(state.get('generation')) is not int or state['generation'] < 1 or len(state['nodes']) > 128:
        raise ValueError('invalid topology')
    names = set()
    for identifier, node in state['nodes'].items():
        if identifier != 'local' and not TOKEN.fullmatch(identifier):
            raise ValueError('invalid node ID')
        endpoint = Settings(**node['settings'])
        if type(node.get('publish', True)) is not bool:
            raise ValueError('invalid node publication flag')
        ws_path(node['ws_path'])
        if node['enabled']:
            if endpoint.node_name in names:
                raise ValueError('node names must be unique')
            names.add(endpoint.node_name)
        if any(type(node.get(k)) is not int or not 0 <= node[k] <= state['generation'] for k in ('desired', 'acked')):
            raise ValueError('invalid node generation')
    from .chains import validate as validate_chains
    return validate_chains(state)


def invalidate(state):
    state['generation'] += 1
    for node in state['nodes'].values():
        if node['enabled']:
            node['desired'] = state['generation']
            node['ready'] = False


def invalidate_nodes(state, identifiers):
    active = [ident for ident in identifiers if ident in state['nodes'] and state['nodes'][ident]['enabled']]
    if active:
        state['generation'] += 1
        for ident in active:
            node = state['nodes'][ident]
            node['desired'], node['ready'] = state['generation'], False


def invalidate_changed(before, after):
    from . import access
    invalidate_nodes(after, access.affected_nodes(before, after))
