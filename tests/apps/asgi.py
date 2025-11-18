import asyncio
import json
import os
import pathlib

import sniffio


PLAINTEXT_RESPONSE = {
    'type': 'http.response.start',
    'status': 200,
    'headers': [[b'content-type', b'text/plain; charset=utf-8']],
}
JSON_RESPONSE = {'type': 'http.response.start', 'status': 200, 'headers': [[b'content-type', b'application/json']]}
MEDIA_RESPONSE = {
    'type': 'http.response.start',
    'status': 200,
    'headers': [[b'content-type', b'image/png'], [b'content-length', b'95']],
}


async def info(scope, receive, send):
    await send(JSON_RESPONSE)
    await send(
        {
            'type': 'http.response.body',
            'body': json.dumps(
                {
                    'type': scope['type'],
                    'asgi': scope['asgi'],
                    'http_version': scope['http_version'],
                    'scheme': scope['scheme'],
                    'method': scope['method'],
                    'path': scope['path'],
                    'query_string': scope['query_string'].decode('latin-1'),
                    'headers': {k.decode('utf8'): v.decode('utf8') for k, v in scope['headers']},
                    'extensions': scope['extensions'],
                    'state': scope['state'],
                }
            ).encode('utf8'),
            'more_body': False,
        }
    )


async def sniff_aio_impl(scope, receive, send):
    await send(PLAINTEXT_RESPONSE)
    await send(
        {'type': 'http.response.body', 'body': sniffio.current_async_library().encode('utf8'), 'more_body': False}
    )


async def echo(scope, receive, send):
    await send(PLAINTEXT_RESPONSE)
    more_body = True
    body = b''
    while more_body:
        msg = await receive()
        more_body = msg['more_body']
        body += msg['body']
    await send({'type': 'http.response.body', 'body': body, 'more_body': False})


async def pathsend(scope, receive, send):
    path = pathlib.Path.cwd() / 'tests' / 'fixtures' / 'media.png'
    await send(MEDIA_RESPONSE)
    await send({'type': 'http.response.pathsend', 'path': str(path)})


async def pathsend_range(scope, receive, send):
    headers_dict = {k.decode('utf8'): v.decode('utf8') for k, v in scope['headers']}
    file_path = headers_dict['file-path']
    range_header = headers_dict['range']
    start, end = [int(v) for v in range_header.removeprefix('bytes=').split('-')]
    file_size = os.stat(file_path).st_size
    if start >= file_size:
        await send({'type': 'http.response.start', 'status': 416, 'headers': [[b'content-range', f'bytes */{file_size}'.encode()], [b'4xx-reason', b'out']]})
        return await send({'type': 'http.response.body', 'body': b'', 'more_body': False})
    if end >= file_size:
        end = file_size - 1
    if start > end:
        await send({'type': 'http.response.start', 'status': 416, 'headers': [[b'content-range', f'bytes */{file_size}'.encode()], [b'4xx-reason', b'invalid']]})
        return await send({'type': 'http.response.body', 'body': b'', 'more_body': False})

    headers = [[b'content-type', b'text/plain'], [b'content-length', str(end - start + 1).encode()], [b'content-range', f'bytes {start}-{end}/{file_size}'.encode()]]
    await send({'type': 'http.response.start', 'status': 206, 'headers': headers})
    await send({'type': 'http.response.pathsend', 'path': file_path, 'start': start, 'end': end + 1})


async def ws_reject(scope, receive, send):
    return


async def ws_info(scope, receive, send):
    await send({'type': 'websocket.accept'})
    await send(
        {
            'type': 'websocket.send',
            'text': json.dumps(
                {
                    'type': scope['type'],
                    'asgi': scope['asgi'],
                    'http_version': scope['http_version'],
                    'scheme': scope['scheme'],
                    'path': scope['path'],
                    'query_string': scope['query_string'].decode('latin-1'),
                    'headers': {k.decode('utf8'): v.decode('utf8') for k, v in scope['headers']},
                    'subprotocols': scope['subprotocols'],
                }
            ),
        }
    )
    await send({'type': 'websocket.close'})


async def ws_echo(scope, receive, send):
    await send({'type': 'websocket.accept'})

    while True:
        msg = await receive()
        if msg['type'] == 'websocket.connect':
            continue
        if msg['type'] == 'websocket.disconnect':
            break
        rv = {'type': 'websocket.send', 'bytes': None, 'text': None}
        key = 'text' if 'text' in msg else 'bytes'
        rv[key] = msg[key]
        await send(rv)

    await send({'type': 'websocket.close'})


async def ws_push(scope, receive, send):
    await send({'type': 'websocket.accept'})

    try:
        while True:
            await send({'type': 'websocket.send', 'text': 'ping'})
    except Exception:
        pass


async def err_app(scope, receive, send):
    1 / 0


async def err_proto_msg(scope, receive, send):
    await send(PLAINTEXT_RESPONSE)
    try:
        await send({'type': 'wrong.msg'})
    except Exception as e:
        msg = e.args[0]
    await send({'type': 'http.response.body', 'body': msg.encode('utf8'), 'more_body': False})


async def err_proto_flow(scope, receive, send):
    await send(PLAINTEXT_RESPONSE)
    await send({'type': 'http.response.body', 'body': b'msg1', 'more_body': False})
    try:
        await send({'type': 'http.response.body', 'body': b'msg2', 'more_body': True})
    except Exception:
        pass
    try:
        await send({'type': 'http.response.body', 'body': b'msg3', 'more_body': False})
    except Exception:
        pass


async def timeout_n(scope, receive, send):
    async def _inner():
        return b'ok'

    await send(PLAINTEXT_RESPONSE)
    try:
        ret = await asyncio.wait_for(_inner(), None)
    except asyncio.TimeoutError:
        ret = b'timeout'
    await send({'type': 'http.response.body', 'body': ret, 'more_body': False})


async def timeout_w(scope, receive, send):
    async def _inner():
        await asyncio.sleep(3)
        return b'ok'

    await send(PLAINTEXT_RESPONSE)
    try:
        ret = await asyncio.wait_for(_inner(), 1)
    except asyncio.TimeoutError:
        ret = b'timeout'
    await send({'type': 'http.response.body', 'body': ret, 'more_body': False})


async def lifespan(scope, receive, send):
    msg = await receive()
    if msg['type'] == 'lifespan.startup':
        scope['state']['global'] = 'test'
        await send({'type': 'lifespan.startup.complete'})


def app(scope, receive, send):
    if scope['type'] == 'lifespan':
        return lifespan(scope, receive, send)
    return {
        '/info': info,
        '/sniffio': sniff_aio_impl,
        '/echo': echo,
        '/file': pathsend,
        '/file_range': pathsend_range,
        '/ws_reject': ws_reject,
        '/ws_info': ws_info,
        '/ws_echo': ws_echo,
        '/ws_push': ws_push,
        '/err_app': err_app,
        '/err_proto/type': err_proto_msg,
        '/err_proto/flow': err_proto_flow,
        '/timeout_n': timeout_n,
        '/timeout_w': timeout_w,
    }.get(scope['path'], info)(scope, receive, send)
