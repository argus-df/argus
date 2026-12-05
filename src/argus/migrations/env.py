"""Environnement Alembic d'ARGUS : la connexion est fournie par argus.core.db."""

from alembic import context

from argus.core.models import Base

config = context.config
connection = config.attributes["connection"]
context.configure(connection=connection, target_metadata=Base.metadata, render_as_batch=True)
with context.begin_transaction():
    context.run_migrations()
