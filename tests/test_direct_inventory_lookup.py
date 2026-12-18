"""The name-based CycloneDX lookup serves direct projects, named by their
full name (ADR 0026), through the export every project uses and without
Dependency-Track (ADR 0023)."""

import json

from mosa import main

LIB = {"type": "library", "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"}


def test_named_export_of_a_direct_project_never_asks_dependency_track(client, mock_dt_client, tmp_path):
    main.app.dependency_overrides[main.get_current_user] = lambda: "rita"
    main.sbom_upload_store.reset(str(tmp_path / "mosa.sqlite"))
    try:
        main.sbom_upload_store.create_direct_project("shop", created_by="admin")
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB]}
        main.sbom_upload_store.accept(
            "shop", "1", "ci/app", json.dumps(bom).encode(), uploader="ci", token_id="t"
        )
        mock_dt_client.reset_mock()

        response = client.get(
            "/api/cyclonedx", params={"name": "direct:shop", "version": "1", "variant": "inventory"}
        )
        # The default variant is the VDR.
        default_variant = client.get("/api/cyclonedx", params={"name": "direct:shop", "version": "1"})

        assert response.status_code == 200
        assert response.json()["components"][0]["name"] == "lib"
        assert default_variant.status_code == 200
        assert default_variant.json()["vulnerabilities"] == []
        # Not the project list, and no other call either.
        assert mock_dt_client.method_calls == []
    finally:
        main.app.dependency_overrides.pop(main.get_current_user, None)
        main.sbom_upload_store.reset(None)
