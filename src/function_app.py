"""Timer discovery, Sandbox workers, and protected configuration and status."""

import json
import logging
import time
import typing
from http import HTTPStatus
from itertools import islice

import azure.functions as func
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

from anyrun_mdo.analysis_options import InvalidWindowsProfile
from anyrun_mdo.artifacts import valid_graph_id
from anyrun_mdo.config import Settings
from anyrun_mdo.engine import Engine, RecoveryConflict, public_status
from anyrun_mdo.graph import GraphClient
from anyrun_mdo.incremental import check_alert, public_alert, scan, sweep_staged_inputs
from anyrun_mdo.orchestration import (
    MAX_CONFIGURATION_BYTES,
    Coordinator,
    IncompleteProfile,
    project_alert_run,
)
from anyrun_mdo.store import Busy, defer_for_profile, from_env, valid_key

# Azure Functions rejects built-in list[str] when indexing queue output bindings.
QueueOutput = func.Out[typing.List[str]]  # noqa: UP006

MAX_CURSOR_LENGTH = 8192
MAX_OFFSET = 100000
MAX_PAGE_SIZE = 100
MAX_RECOVERY_BYTES = 1024


app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


def _queue_work_key(message, queue):
    try:
        body = message.get_body().decode('utf-8')
        is_alert = queue == 'control' and body.startswith('alert:')
        key = body.removeprefix('alert:') if is_alert else body
        return is_alert, valid_key(key)
    except ValueError:  # Includes bytes that cannot be decoded as UTF-8.
        logging.warning('MDO discarded a malformed %s queue message', queue)
        return None


def _discover_alerts(coordinator, controls):
    settings = None
    try:
        profile, settings = coordinator.profile_and_settings()
    except Exception as error:
        logging.warning('MDO discovery is waiting for its configuration (%s)', type(error).__name__)
    if settings and settings.submit:
        try:
            graph = GraphClient(settings)
            alerts = from_env('alerts')
            observed = scan(settings, profile, graph, coordinator.profiles, alerts)
            controls.extend('alert:' + key for key in observed)
            if settings.trigger_mode == 'comment':
                reconciled = scan(
                    settings, profile, graph, coordinator.profiles, alerts, reconcile=True
                )
                controls.extend('alert:' + key for key in reconciled)
        except Exception as error:
            logging.error('MDO incremental discovery failed (%s)', type(error).__name__)
    return settings


@app.timer_trigger(schedule='0 * * * * *', arg_name='timer', run_on_startup=False)
@app.queue_output(arg_name='outbox', queue_name='anyrun-mdo-jobs', connection='AzureWebJobsStorage')
@app.queue_output(
    arg_name='control_outbox', queue_name='anyrun-mdo-control', connection='AzureWebJobsStorage'
)
def discover(timer: func.TimerRequest, outbox: QueueOutput, control_outbox: QueueOutput):
    base = Settings.from_env()
    if not base.polling:
        return
    coordinator = Coordinator(base)
    controls = []
    settings = _discover_alerts(coordinator, controls)
    timestamp = int(time.time())
    try:
        sweep_staged_inputs(base, coordinator.profiles, coordinator.jobs, timestamp)
    except Exception as error:
        logging.warning('MDO staged input sweep failed (%s)', type(error).__name__)
    jobs = []
    for namespace, key in coordinator.profiles.due_work(
        timestamp,
        include_planned=bool(settings and settings.submit),
    ):
        if namespace == 'jobs':
            jobs.append(key)
        else:
            controls.append('alert:' + key if namespace == 'alerts' else key)
    if jobs:
        outbox.set(jobs)
    if controls:
        control_outbox.set(list(dict.fromkeys(controls)))


@app.queue_trigger(
    arg_name='message', queue_name='anyrun-mdo-jobs', connection='AzureWebJobsStorage'
)
def worker(message: func.QueueMessage):
    work = _queue_work_key(message, 'jobs')
    if work is None:
        return
    _, key = work
    store = from_env()
    coordinator = Coordinator(Settings.from_env(), jobs=store)
    try:
        try:
            _, settings = coordinator.profile_and_settings()
        except ValueError:
            defer_for_profile(store, key, int(time.time()))
            return
        status = Engine(settings, store, GraphClient(settings)).run(key)
    except Busy:
        return  # Another delivery owns the durable job; timer outbox recovers expired owners.
    logging.info('MDO job %s: %s', status['job_id'], status['state'])


@app.route(route='jobs/{job_id}', trigger_arg_name='request', methods=['GET'])
def status(request: func.HttpRequest):
    try:
        value = from_env().get(request.route_params['job_id'])
    except ValueError:
        return func.HttpResponse('Invalid job id', status_code=400)
    if value is None or value.get('tenant') != Settings.from_env().tenant:
        return func.HttpResponse('Not found', status_code=404)
    return func.HttpResponse(
        json.dumps(public_status(value, details=True)), mimetype='application/json'
    )


@app.route(route='jobs/{job_id}/recover', trigger_arg_name='request', methods=['POST'])
def recover_job(request: func.HttpRequest):
    try:
        key = valid_key(request.route_params.get('job_id', ''))
        if len(request.get_body()) > MAX_RECOVERY_BYTES:
            return func.HttpResponse('Request too large', status_code=413)
        payload = request.get_json()
        if (
            not isinstance(payload, dict)
            or set(payload) - {'task_uuid'}
            or ('task_uuid' in payload and not isinstance(payload['task_uuid'], str))
        ):
            raise ValueError('Invalid recovery payload')
        settings = Settings.from_env()
        if not settings.polling:
            raise RecoveryConflict('Connector is stopped.')
        state = Engine(settings, from_env()).recover(key, payload.get('task_uuid'))
    except (FileNotFoundError, ResourceNotFoundError):
        return func.HttpResponse('Not found', status_code=404)
    except RecoveryConflict as error:
        return func.HttpResponse(str(error), status_code=409)
    except Busy:
        return func.HttpResponse('Job is busy. Check its status before retrying.', status_code=409)
    except ValueError:
        return func.HttpResponse('Invalid job ID or recovery request.', status_code=400)
    return func.HttpResponse(json.dumps(state), status_code=202, mimetype='application/json')


@app.route(route='jobs', trigger_arg_name='request', methods=['GET'])
def jobs(request: func.HttpRequest):
    """Function-key protected inventory; no raw emails or credentials."""
    store = from_env()
    try:
        limit = int(request.params.get('limit', '50'))
        offset = int(request.params.get('offset', '0'))
        cursor = request.params.get('cursor')
        if (
            not 1 <= limit <= MAX_PAGE_SIZE
            or not 0 <= offset <= MAX_OFFSET
            or (cursor is not None and (offset or len(cursor) > MAX_CURSOR_LENGTH))
        ):
            raise ValueError('Invalid pagination')
    except ValueError:
        return func.HttpResponse('Invalid pagination', status_code=400)
    if cursor is not None:
        try:
            keys, token = store.page_ids(cursor or None, page_size=limit)
        except HttpResponseError as error:
            if error.status_code != HTTPStatus.BAD_REQUEST:
                raise
            return func.HttpResponse('Invalid pagination cursor', status_code=400)
        response = {'next_cursor': token}
    else:
        keys = list(islice(store.iter_ids(page_size=limit + 1), offset, offset + limit + 1))
        response = {'next_offset': offset + limit if len(keys) > limit else None}
    tenant = Settings.from_env().tenant
    values = []
    for key in keys[:limit]:
        value = store.get(key)
        if value is not None and value.get('tenant') == tenant:
            values.append(public_status(value))
    return func.HttpResponse(json.dumps({'jobs': values, **response}), mimetype='application/json')


@app.route(route='alerts/{alert_id}', trigger_arg_name='request', methods=['GET'])
def alert_status(request: func.HttpRequest):
    alert_id = request.route_params['alert_id']
    if not valid_graph_id(alert_id):
        return func.HttpResponse('Invalid alert id', status_code=400)
    tenant = Settings.from_env().tenant
    alerts, jobs = from_env('alerts'), from_env('jobs')
    states = alerts.alert_states(tenant, alert_id)
    return func.HttpResponse(
        json.dumps(
            {'alert_id': alert_id, 'requests': [public_alert(state, jobs) for state in states]}
        ),
        mimetype='application/json',
    )


@app.route(route='dispatch', trigger_arg_name='request', methods=['POST'])
@app.queue_output(
    arg_name='control_outbox', queue_name='anyrun-mdo-control', connection='AzureWebJobsStorage'
)
def dispatch(request: func.HttpRequest, control_outbox: QueueOutput):
    try:
        if len(request.get_body()) > MAX_CONFIGURATION_BYTES:
            return func.HttpResponse('Request too large', status_code=413)
        state = Coordinator(Settings.from_env()).enqueue(request.get_json())
        control_outbox.set([state['run_id']])
        return func.HttpResponse(
            json.dumps({'run_id': state['run_id'], 'state': 'queued'}),
            status_code=202,
            mimetype='application/json',
        )
    except ValueError:
        return func.HttpResponse(
            'Invalid dispatch request or workflow configuration; check processing settings.',
            status_code=400,
        )
    except Busy:
        return func.HttpResponse(
            'Configuration is being updated; retry this request.', status_code=409
        )


@app.queue_trigger(
    arg_name='message', queue_name='anyrun-mdo-control', connection='AzureWebJobsStorage'
)
@app.queue_output(arg_name='outbox', queue_name='anyrun-mdo-jobs', connection='AzureWebJobsStorage')
def controller(message: func.QueueMessage, outbox: QueueOutput):
    work = _queue_work_key(message, 'control')
    if work is None:
        return
    is_alert, key = work
    base = Settings.from_env()
    coordinator = Coordinator(base)
    alerts = from_env('alerts')
    try:
        try:
            profile, settings = coordinator.profile_and_settings()
        except ValueError:
            defer_for_profile(alerts if is_alert else coordinator.runs, key, int(time.time()))
            return
        if not is_alert:
            state = coordinator.execute(key, alerts, profile, settings)
            logging.info('MDO discovery run %s: %s', state['run_id'], state['state'])
            if state['state'] != 'waiting_for_alert':
                return
            key = state['alert_key']
        messages = check_alert(settings, GraphClient(settings), alerts, coordinator.jobs, key)
        if messages:
            outbox.set(messages)
    except Busy:
        return


@app.route(route='runs/{run_id}', trigger_arg_name='request', methods=['GET'])
def run_status(request: func.HttpRequest):
    try:
        state = from_env('runs').get(request.route_params['run_id'])
    except ValueError:
        return func.HttpResponse('Invalid run id', status_code=400)
    if state is None or state.get('tenant') != Settings.from_env().tenant:
        return func.HttpResponse('Not found', status_code=404)
    state = project_alert_run(state, from_env('alerts'))
    return func.HttpResponse(json.dumps(state), mimetype='application/json')


@app.route(route='configuration', trigger_arg_name='request', methods=['GET', 'POST'])
def configuration(request: func.HttpRequest):
    try:
        coordinator = Coordinator(Settings.from_env())
        if request.method == 'POST':
            if len(request.get_body()) > MAX_CONFIGURATION_BYTES:
                return func.HttpResponse('Configuration too large', status_code=413)
            result = coordinator.save_configuration(request.get_json())
        else:
            result, _ = coordinator.profile_and_settings()
        return func.HttpResponse(json.dumps(result), mimetype='application/json')
    except (InvalidWindowsProfile, IncompleteProfile) as error:
        return func.HttpResponse(str(error), status_code=400)
    except ValueError:
        return func.HttpResponse('Invalid or uninitialized workflow configuration', status_code=400)
    except Busy:
        return func.HttpResponse('Configuration update in progress', status_code=409)
