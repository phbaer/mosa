import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from .code_evidence_services import (
    CodeEvidenceError,
    CodeEvidenceNotFoundError,
    CodeEvidenceWithdrawnError,
)
from .project_names import canonical_project_name


class CodeEvidenceWithdrawRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)



def create_code_evidence_router(code_evidence_store, get_user_role, current_user_dependency):
    router = APIRouter()

    @router.get(
        "/projects/{project_name}/vulnerabilities/{vuln_id}/code-evidence",
    )
    async def code_evidence_list_for_vulnerability(
        project_name: str,
        vuln_id: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        component_name: Annotated[list[str] | None, Query()] = None,
        vuln_alias: Annotated[list[str] | None, Query()] = None,
        include_withdrawn: Annotated[bool, Query()] = False,
    ):
        store = code_evidence_store
        if store is None:
            return {"items": [], "withdrawn_count": 0}
        records = await asyncio.to_thread(
            store.list_for_vulnerability,
            canonical_project_name(project_name),
            [vuln_id, *(vuln_alias or [])],
            component_name,
            True,
        )
        withdrawn_count = sum(1 for record in records if record["withdrawn"])
        if not include_withdrawn:
            records = [record for record in records if not record["withdrawn"]]
        return {
            "items": await asyncio.to_thread(store.with_applications, records),
            "withdrawn_count": withdrawn_count,
        }

    async def evidence_record(evidence_id: str):
        store = code_evidence_store
        record = await asyncio.to_thread(store.get, evidence_id) if store is not None else None
        if record is None:
            raise HTTPException(status_code=404, detail="Code evidence not found.")
        return store, record

    @router.post("/code-evidence/{evidence_id}/attachments")
    async def evidence_attachment_upload(
        evidence_id: str, request: Request, filename: str,
        user: Annotated[str, Depends(current_user_dependency)],
        description: str = "", media_type: str = "application/octet-stream",
        replaces_attachment_id: str | None = None,
    ):
        from .code_evidence_services import MAX_ATTACHMENT_BYTES
        store, record = await evidence_record(evidence_id)
        if str(get_user_role(user) or '').upper() != 'REVIEWER' and record['author']['username'] != user:
            raise HTTPException(status_code=403, detail="Only the author or a reviewer may upload evidence attachments")
        content = bytearray()
        async for chunk in request.stream():
            if len(content) + len(chunk) > MAX_ATTACHMENT_BYTES:
                raise HTTPException(status_code=413, detail="Attachments are limited to 10 MiB")
            content.extend(chunk)
        try:
            return await asyncio.to_thread(store.add_attachment, evidence_id, filename=filename,
                content=bytes(content), uploaded_by=user, description=description,
                media_type=media_type, replaces_attachment_id=replaces_attachment_id)
        except CodeEvidenceWithdrawnError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CodeEvidenceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/code-evidence/{evidence_id}/attachments/{attachment_id}")
    async def evidence_attachment_download(evidence_id: str, attachment_id: str,
        user: Annotated[str, Depends(current_user_dependency)]):
        from urllib.parse import quote
        store, _record = await evidence_record(evidence_id)
        try:
            metadata, content = await asyncio.to_thread(store.download_attachment, evidence_id, attachment_id)
        except CodeEvidenceNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Attachment not found") from exc
        except CodeEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return Response(content, media_type="application/octet-stream", headers={
            "Content-Disposition": "attachment; filename*=UTF-8''" + quote(metadata['filename'], safe=''),
            "X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store",
            "X-Content-SHA256": metadata['sha256'],
        })

    @router.get("/code-evidence/{evidence_id}/package")
    async def evidence_package_download(evidence_id: str,
        user: Annotated[str, Depends(current_user_dependency)]):
        if code_evidence_store is None:
            raise HTTPException(status_code=404, detail="Code evidence not found.")
        try:
            content = await asyncio.to_thread(code_evidence_store.evidence_package, evidence_id)
        except CodeEvidenceNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Code evidence not found.") from exc
        except CodeEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return Response(content, media_type="application/zip", headers={
            "Content-Disposition": 'attachment; filename="evidence-package.zip"',
            "X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store",
        })

    @router.post(
        "/code-evidence/{evidence_id}/withdraw",
    )
    async def code_evidence_withdraw(
        evidence_id: str,
        req: CodeEvidenceWithdrawRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        store = code_evidence_store
        record = (
            await asyncio.to_thread(store.get, evidence_id) if store is not None else None
        )
        if record is None:
            raise HTTPException(status_code=404, detail="Code evidence not found.")
        is_reviewer = str(get_user_role(user) or "").upper() == "REVIEWER"
        if not is_reviewer and record["author"]["username"] != user:
            raise HTTPException(
                status_code=403,
                detail="Only a reviewer or the author can withdraw code evidence.",
            )
        try:
            withdrawn = await asyncio.to_thread(
                store.withdraw, evidence_id, user, req.reason
            )
        except CodeEvidenceNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Code evidence not found.") from exc
        except CodeEvidenceWithdrawnError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CodeEvidenceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return withdrawn

    return router
