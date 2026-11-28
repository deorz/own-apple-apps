"""Token-protected OTA manifest and package delivery (nginx serves the files)."""

import plistlib
import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from ownapps.web.deps import available

router = APIRouter()


def ota_access(request: Request, order_id: str, app_id: str, resource: str):
    store = request.app.state.store
    order = store.order(order_id)
    item = request.app.state.lifecycle.application(order_id, app_id)
    if (
        not available(request, order)
        or order['state'] != 'published'
        or not item
        or item['state'] != 'published'
        or not request.app.state.ota.verify(request.query_params.get('token', ''), order, app_id, resource)
    ):
        raise HTTPException(401, 'access_denied')
    return order, item


@router.api_route('/ota/{order_id}/manifest/{app_id}.plist', methods=['GET', 'HEAD'])
def manifest(request: Request, order_id: str, app_id: str):
    order, item = ota_access(request, order_id, app_id, 'manifest')
    settings = request.app.state.settings
    ota = request.app.state.ota
    url = settings.public_origin + f'/ota/{order_id}/package/{app_id}.ipa?token=' + ota.issue(order, app_id, 'package')
    data = plistlib.dumps(
        {
            'items': [
                {
                    'assets': [{'kind': 'software-package', 'url': url}],
                    'metadata': {
                        'bundle-identifier': item['bundle_id'],
                        'bundle-version': item['build'],
                        'kind': 'software',
                        'title': item['title'],
                    },
                }
            ]
        }
    )
    return Response(
        b'' if request.method == 'HEAD' else data,
        media_type='application/xml',
        headers={'Content-Length': str(len(data))},
    )


@router.api_route('/ota/{order_id}/package/{app_id}.ipa', methods=['GET', 'HEAD'])
def package(request: Request, order_id: str, app_id: str):
    order, item = ota_access(request, order_id, app_id, 'package')
    expected = order_id + '/' + app_id + '.ipa'
    if item['storage_key'] != expected or not re.fullmatch(r'[0-9a-f-]{36}/[0-9a-f-]{36}\.ipa', expected):
        raise HTTPException(401, 'access_denied')
    return Response(headers={'X-Accel-Redirect': '/_protected/' + expected, 'Content-Type': 'application/octet-stream'})
