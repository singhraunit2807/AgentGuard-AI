"""Read-only account binding for operator-verified fixed sandbox fixtures."""
from uuid import UUID
from fastapi import Header, HTTPException
from starlette.responses import JSONResponse
from backend.api import account_security as security


def install_sandbox_receipts(app):
    if getattr(app.state, 'sandbox_receipts_installed', False):
        return

    @app.get('/api/v1/account/sandbox-receipts')
    def sandbox_receipts(authorization: str = Header(default='')):
        uid = security.verify_user(authorization)
        token = authorization.partition(' ')[2]
        rows = security.request(
            '/rest/v1/agentguard_sandbox_fixture_receipts'
            '?select=id,owner_id,result,created_at&owner_id=eq.' + uid +
            '&order=created_at.desc&limit=20', token=token)
        if not isinstance(rows, list) or len(rows) > 20:
            raise HTTPException(503, 'Sandbox receipts unavailable')
        receipts = []
        for row in rows:
            try:
                if row['owner_id'] != uid or row['result'] not in ('PASS', 'FAIL'):
                    raise ValueError('Invalid receipt')
                rid = str(UUID(row['id']))
                created = row['created_at']
                if not isinstance(created, str) or len(created) > 64:
                    raise ValueError('Invalid timestamp')
                receipts.append({'id': rid, 'result': row['result'], 'created_at': created})
            except (KeyError, TypeError, ValueError, AttributeError):
                raise HTTPException(503, 'Sandbox receipts unavailable') from None
        return JSONResponse({'authenticated': True, 'operation': 'ISOLATION_FIXTURE',
                             'scope': 'COMPLETED_OPERATOR_VERIFIED_RECEIPTS_ONLY',
                             'execution_enabled': False, 'receipts': receipts},
                            headers={'Cache-Control': 'no-store'})

    app.state.sandbox_receipts_installed = True
