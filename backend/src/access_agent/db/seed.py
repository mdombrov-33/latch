"""Insert the synthetic lab catalog and identities using an explicit local command."""

from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from access_agent.db.local import local_app_engine
from access_agent.db.models import Department, Resource, User, UserRole
from access_agent.identity.keycloak import LOCAL_ISSUER

SEED_ISSUER = "https://access-lab.invalid/realms/access-lab"

_DEPARTMENTS = {"engineering": "Engineering", "finance": "Finance"}
_USERS = (
    ("engineering-employee-1", "Avery Chen", "engineering"),
    ("engineering-employee-2", "Jordan Ortiz", "engineering"),
    ("engineering-manager", "Morgan Rivera", "engineering"),
    ("finance-employee-1", "Sam Patel", "finance"),
    ("finance-employee-2", "Drew Kim", "finance"),
    ("finance-manager", "Alex Brooks", "finance"),
    ("security-admin", "Taylor Reed", None),
)
_RESOURCES = (
    ("handbook", "Handbook", None, "low", "read", 24),
    ("engineering-wiki", "Engineering wiki", "engineering", "low", "read", 8),
    ("dev-environment", "Development environment", "engineering", "moderate", "use", 8),
    ("staging-db", "Staging database", "engineering", "moderate", "read", 4),
    ("finance-reports", "Finance reports", "finance", "moderate", "read", 4),
    ("production-db", "Production database", "engineering", "sensitive", "read", 1),
    ("payroll", "Payroll", "finance", "sensitive", "read", 1),
    ("infrastructure-admin", "Infrastructure admin", None, "prohibited", "admin", 0),
)


def seed_catalog(session: Session, *, issuer: str = SEED_ISSUER) -> None:
    # Conflict handling preserves authoritative edits and makes repeated inserts safe.
    session.execute(
        insert(Department).on_conflict_do_nothing(index_elements=[Department.slug]),
        [{"slug": slug, "name": name} for slug, name in _DEPARTMENTS.items()],
    )
    department_ids = {
        slug: department_id
        for slug, department_id in session.execute(
            select(Department.slug, Department.id).where(
                Department.slug.in_(_DEPARTMENTS)
            )
        )
    }

    new_users = session.execute(
        insert(User)
        .on_conflict_do_nothing(index_elements=[User.issuer, User.subject])
        .returning(User.id, User.subject),
        [
            {
                "issuer": issuer,
                "subject": str(uuid5(NAMESPACE_URL, f"{SEED_ISSUER}/{key}")),
                "display_name": name,
                "department_id": department_ids[department] if department else None,
            }
            for key, name, department in _USERS
        ],
    ).all()
    roles_by_subject = {
        str(uuid5(NAMESPACE_URL, f"{SEED_ISSUER}/{key}")): (
            "security_admin"
            if department is None
            else "manager"
            if key.endswith("-manager")
            else "employee"
        )
        for key, _, department in _USERS
    }
    if new_users:
        session.execute(
            insert(UserRole),
            [
                {"user_id": user_id, "role": roles_by_subject[subject]}
                for user_id, subject in new_users
            ],
        )
    session.execute(
        insert(Resource).on_conflict_do_nothing(index_elements=[Resource.slug]),
        [
            {
                "slug": slug,
                "name": name,
                "department_id": department_ids[department] if department else None,
                "risk": risk,
                "permission": permission,
                "max_duration_seconds": hours * 3600,
                "synthetic_payload": {"description": f"Synthetic fixture for {name}."},
            }
            for slug, name, department, risk, permission, hours in _RESOURCES
        ],
    )


def main() -> None:
    with (
        Session(local_app_engine("latch_migration"), autobegin=False) as session,
        session.begin(),
    ):
        seed_catalog(session, issuer=LOCAL_ISSUER)


if __name__ == "__main__":
    main()
