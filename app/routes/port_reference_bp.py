# Port reference page: every service PortWatch knows, in plain language.
"""A read-only reference for any signed-in role.

It exists so a finding does not have to be taken on trust: the operator can read
what the port does before deciding whether to approve it, and the risk numbers
shown here are the same ones the classifier uses, so an Administrator's override
is visible immediately.
"""
from flask import Blueprint, render_template

from app.auth import login_required, get_current_user
from core import portinfo

port_reference_bp = Blueprint('port_reference_bp', __name__)


@port_reference_bp.route('/ports')
@login_required
def port_reference():
    groups = portinfo.reference_rows()
    return render_template(
        'port_reference.html',
        groups=groups,
        total=portinfo.service_count(),
        user=get_current_user(),
    )
