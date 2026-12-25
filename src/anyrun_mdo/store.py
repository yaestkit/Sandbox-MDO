import copy
import json
import logging
import os
import re
import threading
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from functools import lru_cache
from http import HTTPStatus
from itertools import islice
from pathlib import Path

from .artifacts import fingerprint

INPUT_PARTS = 3


def now():
    return iso(datetime.now(UTC))


def iso(value):
    return value.isoformat().replace('+00:00', 'Z')


def valid_key(key):
    if not re.fullmatch(r'[a-f0-9]{64}', key):
        raise ValueError('Invalid state key')
    return key


class Busy(RuntimeError):
    pass


ACTIVE_WORK = {
    'jobs': {
        'queued',
        'running',
        'retryable',
        'waiting_for_verdict',
        'waiting_for_ioc',
        'analyzed',
        'comments_pending',
    },
    'runs': {'queued', 'running', 'retryable'},
    'alerts': {'queued', 'waiting_for_evidence', 'retryable'},
}
NAMESPACES = {*ACTIVE_WORK, 'profiles'}


def sibling(store, namespace):
    if namespace not in NAMESPACES:
        raise ValueError('Invalid namespace')
    result = copy.copy(store)
    result.namespace = namespace
    return result


def has_pending_work(namespace, state):
    return (
        (namespace == 'jobs' and bool(state.get('failure_pending')))
        or state.get('state') in ACTIVE_WORK.get(namespace, ())
        or (namespace == 'alerts' and bool(state.get('pending_notice')))
    )


def work_tags(namespace, state):
    if state and has_pending_work(namespace, state):
        return {'mdo_due': f'{int(state.get("next_check_at", 0)):012d}'}
    return {}


def blob_tags(namespace, state):
    tags = work_tags(namespace, state)
    if namespace in ACTIVE_WORK and not tags:
        tags['mdo_due'] = 'terminal'
    if namespace == 'jobs' and state.get('state') == 'planned':
        tags['mdo_planned'] = f'{int(state.get("next_check_at", 0)):012d}'
    if namespace == 'alerts' and state.get('tenant') and state.get('alert_id'):
        tags['mdo_alert'] = fingerprint(state['tenant'], state['alert_id'])
    return tags


def defer_for_profile(store, key, timestamp):
    with store.job(key) as session:
        state = session.data
        active = has_pending_work(store.namespace, state) or (
            store.namespace == 'jobs' and state['state'] == 'planned'
        )
        if active and state.get('next_check_at', 0) <= timestamp:
            state['next_check_at'] = timestamp + 300
            session.save()


def input_path(reference):
    parts = reference.split('/')
    if len(parts) != INPUT_PARTS:
        raise ValueError('Invalid staged input reference')
    return 'inputs/jobs/' + '/'.join(valid_key(part) for part in parts)


class Session:
    def __init__(self, data, write, check=lambda: None):
        self.data, self._write, self.check = data, write, check

    def save(self):
        self.check()
        self.data['updated_at'] = now()
        self._write(json.dumps(self.data, ensure_ascii=False).encode())


@lru_cache(maxsize=2)
def state_container(connection):
    from azure.core.exceptions import ResourceExistsError
    from azure.storage.blob import BlobServiceClient

    container = BlobServiceClient.from_connection_string(
        connection, retry_total=0, connection_timeout=5, read_timeout=15
    ).get_container_client('anyrun-mdo-private')
    with suppress(ResourceExistsError):
        container.create_container()
    return container


class BlobStore:
    """Lease the status blob itself so stale workers cannot overwrite checkpoints."""

    def __init__(self, connection, namespace='jobs'):
        if namespace not in NAMESPACES:
            raise ValueError('Invalid namespace')
        self.namespace = namespace
        self.container = state_container(connection)

    def create(self, key, data):
        from azure.core.exceptions import ResourceExistsError

        try:
            self.container.upload_blob(
                self.namespace + '/' + valid_key(key) + '.json',
                json.dumps(data, ensure_ascii=False).encode(),
                overwrite=False,
                tags=blob_tags(self.namespace, data),
            )
            return True
        except ResourceExistsError:
            return False

    def get(self, key):
        from azure.core.exceptions import ResourceNotFoundError

        try:
            return json.loads(
                self.container.download_blob(
                    self.namespace + '/' + valid_key(key) + '.json'
                ).readall()
            )
        except ResourceNotFoundError:
            return None

    def iter_ids(self, page_size=100):
        for item in self.container.list_blobs(
            name_starts_with=self.namespace + '/', results_per_page=page_size
        ):
            if item.name.endswith('.json'):
                yield Path(item.name).stem

    def page_ids(self, token=None, page_size=50):
        pages = self.container.list_blobs(
            name_starts_with=self.namespace + '/', results_per_page=page_size
        ).by_page(token)
        page = next(pages, ())
        return [
            Path(item.name).stem for item in page if item.name.endswith('.json')
        ], pages.continuation_token

    def due_work(self, timestamp, limit=100, *, include_planned=False):
        # A separate, small budget allows reactivated jobs to drain without crowding out live work.
        if include_planned and limit > 0:
            for item in self._tagged_work('mdo_planned', timestamp, min(10, limit)):
                yield item
                limit -= 1
        if limit > 0:
            yield from self._tagged_work('mdo_due', timestamp, limit)

    def _tagged_work(self, tag, timestamp, limit):
        from azure.core.exceptions import HttpResponseError

        # Keep the query fixed for a continuation. A new sweep picks up newly due jobs.
        profiles = sibling(self, 'profiles')
        key = fingerprint('ANYRUN-MDO-due-cursor', tag)
        cursor = profiles.get(key) or {}
        through = cursor.get('through', int(timestamp))
        where = f'"{tag}" <= \'{through:012d}\''
        found = self.container.find_blobs_by_tags(where, results_per_page=limit)
        pages = found.by_page(cursor.get('token'))
        try:
            page = list(next(pages, ()))
            token = pages.continuation_token
        except HttpResponseError as error:
            if not cursor.get('token') or error.status_code != HTTPStatus.BAD_REQUEST:
                raise
            logging.warning('MDO work cursor expired for %s. Restarting the sweep.', tag)
            page, token = [], None
        if token or cursor.get('token'):
            updated = {'through': through, 'token': token} if token else {}
            if not profiles.create(key, updated):
                with profiles.job(key) as session:
                    session.data.clear()
                    session.data.update(updated)
                    session.save()
        for item in page:
            namespace, _, name = item.name.partition('/')
            if namespace in ACTIVE_WORK and re.fullmatch(r'[a-f0-9]{64}\.json', name):
                yield namespace, name[:-5]
            else:
                logging.warning('MDO skipped malformed work reference in %s', tag)

    def alert_states(self, tenant, alert_id, limit=100):
        tag = fingerprint(tenant, alert_id)
        found = self.container.find_blobs_by_tags(
            f'"mdo_alert" = \'{tag}\'', results_per_page=limit
        )
        values = []
        for item in islice(found, limit):
            namespace, _, name = item.name.partition('/')
            if namespace == 'alerts' and name.endswith('.json'):
                state = self.get(name[:-5])
                if state and (state.get('tenant'), state.get('alert_id')) == (tenant, alert_id):
                    values.append(state)
        return sorted(
            values, key=lambda x: x.get('updated_at') or x.get('created_at', ''), reverse=True
        )

    def put_input(self, key, content):
        from azure.core.exceptions import ResourceExistsError

        with suppress(ResourceExistsError):
            self.container.upload_blob(input_path(key), content, overwrite=False)
        return key

    def input(self, key):
        from azure.core.exceptions import ResourceNotFoundError

        try:
            return self.container.download_blob(input_path(key)).readall()
        except ResourceNotFoundError as error:
            raise FileNotFoundError('Staged sample is unavailable') from error

    def delete_job_input(self, reference):
        from azure.core.exceptions import ResourceNotFoundError

        path = input_path(reference)
        with suppress(ResourceNotFoundError):
            self.container.delete_blob(path, delete_snapshots='include')

    def job_input_page(self, token=None):
        prefix = 'inputs/jobs/'
        pages = self.container.list_blobs(name_starts_with=prefix, results_per_page=50).by_page(
            token
        )
        page = next(pages, ())
        return [
            (item.name.removeprefix(prefix), item.last_modified.timestamp()) for item in page
        ], pages.continuation_token

    @contextmanager
    def job(self, key):
        blob = self.container.get_blob_client(self.namespace + '/' + valid_key(key) + '.json')
        lease = _acquire(blob)
        lost, stop, mutex = threading.Event(), threading.Event(), threading.RLock()

        def check():
            if lost.is_set():
                raise Busy('Storage lease lost; side effects stopped')
            with mutex:
                try:
                    lease.renew()
                except Exception:
                    lost.set()
                    raise

        def heartbeat():
            while not stop.wait(15):
                try:
                    check()
                except Exception:
                    return

        def write(body):
            with mutex:
                if lost.is_set():
                    raise Busy('Storage lease lost')
                blob.upload_blob(
                    body, overwrite=True, lease=lease, tags=blob_tags(self.namespace, data)
                )

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            data = json.loads(blob.download_blob(lease=lease).readall())
            yield Session(data, write, check)
        finally:
            stop.set()
            thread.join(timeout=20)
            with suppress(Exception):
                lease.release()


def from_env(namespace='jobs'):
    connection = os.environ.get('AzureWebJobsStorage', '')
    if not connection:
        raise ValueError('AzureWebJobsStorage is required')
    return BlobStore(connection, namespace=namespace)


def _acquire(blob):
    from azure.core.exceptions import HttpResponseError

    try:
        lease = blob.acquire_lease(lease_duration=60)
    except HttpResponseError as error:
        if error.status_code in {409, 412}:
            raise Busy('Job is already being processed') from error
        raise
    return lease
