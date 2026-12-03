"""Read-only SD archive transport, using the active camera's in-memory session.

Protocol recovered from RecordFileHelper and HSReplayDataTFV3Transmitter.
SD reads never issue live stop, formatting, reboot or card configuration writes.
"""
from contextlib import contextmanager
from datetime import datetime, timedelta
import hashlib
import secrets
import select
import threading
import time
import struct
from contextlib import suppress
from zoneinfo import ZoneInfo
from . import v380_hsc as hsc

REC_LIST, REPLAY, REPLAY_INFO = 0x30220, 0x30222, 0x30224


class SDSessionExpired(ValueError):
    def __init__(self,sid,key):
        super().__init__('Истекла сессия чтения SD-карты (1104); требуется обновление ключа')
        self.sid,self.key=sid,key


class SDReadTimeout(TimeoutError):
    pass


class CameraSD:
    def __init__(self, config, state=None):
        self.config, self.state = config, state
        self.device_id = int(config['device_id'])
        self.zone = ZoneInfo(config.get('timezone', 'Asia/Barnaul'))
        self.lock = threading.RLock()
        self.io = threading.Lock()
        self.current = None
        self.cache = {}
        self.last_error = None
        self.read_session=None
        self.refresh_required=False
        self.refresh_lock=threading.Lock()
        self.session_revision=0
        self.session_refreshes=0
        self.read_expires_at=0

    def session(self, token=None, sid=None, key=None, relays=None):
        with self.lock:
            self.current = (token, sid, key, relays) if token else None
            self.read_session=None
            self.refresh_required=False
            self.read_expires_at=0
            self.session_revision+=1
            if token:self.cache.clear()

    def invalidate_session(self,sid=None,key=None):
        with self.lock:
            active=self.read_session or self.current
            if active and (sid is None or (active[1]==sid and active[2]==key)):
                self.refresh_required=True

    def get_session(self):
        with self.lock:
            base=self.current
            active=self.read_session or base
            refresh=self.refresh_required or bool(self.read_expires_at and time.time()>=self.read_expires_at-10)
        if base is None:raise ValueError('Камера не в сети. SD-архив будет доступен после подключения.')
        if not refresh:return active
        with self.refresh_lock:
            with self.lock:
                if self.current is not base:
                    if self.current is None:raise ValueError('Камера не в сети')
                    return self.read_session or self.current
                if not self.refresh_required and not (self.read_expires_at and time.time()>=self.read_expires_at-10):
                    return self.read_session or self.current
            token=(self.read_session or base)[0]
            response=hsc.fetch_device_public_key(token,self.device_id,timeout=15)
            if response.get('result') in (401,10007) or response.get('error_code') in (401,10007):
                login=hsc.account_login(self.config['account_username'],self.config['account_password'],timeout=15)
                token=(login.get('data') or {}).get('access_token')
                if not token:raise ValueError('Не удалось обновить авторизацию SD-архива')
                if self.state is not None and hasattr(self.state,'secrets'):self.state.secrets.append(token)
                response=hsc.fetch_device_public_key(token,self.device_id,timeout=15)
            data=response.get('data') or {}
            public_key=(response.get('public_key') or response.get('pKey') or response.get('p_key') or
                        (data.get('public_key') or data.get('pKey') or data.get('p_key') if isinstance(data,dict) else None))
            if not public_key:raise ValueError('Камера пока не выдала новый ключ для SD-архива')
            exchange=hsc.https_key_exchange(token,self.device_id,1,str(public_key),timeout=15)
            active=(token,exchange['sid'],exchange['shared_key'],base[3])
            expiry=float(exchange.get('exp') or 0)
            if expiry>1e12:expiry/=1000
            if 0<expiry<86400:expiry+=time.time()
            with self.lock:
                if self.current is not base:raise ValueError('Подключение камеры изменилось во время обновления SD-сессии; повтор будет автоматическим')
                self.read_session=active
                self.refresh_required=False
                self.read_expires_at=expiry if expiry>time.time() else 0
                self.session_refreshes+=1
                self.session_revision+=1
            return active

    @contextmanager
    def channel(self, kind):
        session=self.get_session()
        token, sid, key, relays = session
        sock = None
        errors = []
        for relay in relays[:2]:
            try:
                reply = hsc.call_channel(relay, self.device_id, token, kind, timeout=10)
                if reply.get('code') != 1000:
                    raise ValueError('SD-канал: код '+str(reply.get('code')))
                sock, _ = hsc.open_forward_socket(self.device_id, reply, timeout=10)
                break
            except (OSError, hsc.V380Error, ValueError) as exc:
                errors.append(str(exc))
        if sock is None:
            raise ValueError('Не удалось открыть SD-архив: '+'; '.join(errors))
        try:
            sock.settimeout(20 if kind==5 else 4)
            yield sock, sid, key
        finally:
            if kind==5:
                # Native TFV3 sends shutdown on the download channel when an
                # interval is stopped before the end of its source SD file.
                packet=bytearray(80)
                struct.pack_into('<II',packet,0,1200,16)
                struct.pack_into('<I',packet,64,0x30990)
                packet[68:71]=bytes((1,2,sid&255))
                with suppress(OSError):
                    sock.settimeout(1);sock.sendall(packet)
            sock.close()

    @staticmethod
    def messages(sock, key, seconds=20):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            if not select.select([sock], [], [], min(1, max(0,deadline-time.monotonic())))[0]:
                continue
            command, secure, sid, payload = hsc._recv_iotc(sock)
            if command in (0x38030818, 0x38030822):
                yield hsc._decrypt_json(payload, secure, key)

    def raw_day(self, day, mode=2, filter=11):
        for attempt in range(2):
            try:return self._raw_day_once(day,mode,filter)
            except SDSessionExpired as exc:
                self.invalidate_session(exc.sid,exc.key)
                if attempt:raise
            except (SDReadTimeout,TimeoutError):
                self.invalidate_session()
                if attempt:raise

    def _raw_day_once(self, day, mode=2, filter=11):
        midnight = datetime.strptime(day, '%Y-%m-%d').replace(tzinfo=self.zone)
        start = int(midnight.timestamp()*1000)
        end = int((midnight + timedelta(days=1)).timestamp()*1000)
        if not self.io.acquire(timeout=2):
            raise ValueError('SD-карта занята чтением. Повторите через несколько секунд.')
        try:
            with self.channel(3) as (sock, sid, key):
                ident = secrets.randbelow(100_000_000)+10
                sock.sendall(hsc._iotc_request(REC_LIST, {'filter':filter,'mode':mode,
                    'start':start,'end':end-1}, sid, key, request_id=ident))
                pages, expected = [], 1
                for message in self.messages(sock,key,30):
                    code = (message.get('result') or {}).get('code')
                    # Expired-session replies may have id=0: check before ID matching.
                    if code==1104:raise SDSessionExpired(sid,key)
                    if message.get('id') != ident:
                        continue
                    code = (message.get('result') or {}).get('code')
                    if code != 1000:
                        raise ValueError('Камера отклонила поиск SD-записей: код '+str(code))
                    data = message.get('data') or {}
                    if data.get('slice',expected) != expected:
                        raise ValueError('Камера передала неполный список SD-записей')
                    pages.append(data)
                    expected += 1
                    if len(pages)>100:
                        raise ValueError('Слишком большой список SD-записей')
                    if data.get('flag',0)==0:
                        return {'date':day,'timezone':str(self.zone),'query_start':start,
                                'query_end_exclusive':end,'pages':pages}
                raise SDReadTimeout('Камера не передала список SD-записей за 30 секунд')
        finally:
            self.io.release()

    def segments(self, day):
        with self.lock:
            cached = self.cache.get(day)
            ttl=45 if day==datetime.now(self.zone).date().isoformat() else 3600
            if cached and (time.monotonic()-cached[0]<ttl or self.io.locked()):
                return cached[1]
        data = self.raw_day(day)
        day_ms = data['query_end_exclusive'] - data['query_start']
        result=[]
        for page in data['pages']:
            for detail in page.get('list',[]):
                start, duration = detail.get('s'), detail.get('d')
                if type(start) not in (int,float) or type(duration) not in (int,float) or not 0<=start<day_ms or not 0<duration<=3600000:
                    raise ValueError('Камера передала неверное время SD-записи')
                if detail.get('t') not in (1,2,8):continue
                # Verified against real replay fts/frame timestamps: UTC epoch ms.
                # The SDK adds rawOffset only for its GMT-based display objects.
                wire_start=data['query_start']+int(start)
                ident=hashlib.sha256(f'{day}:{start}:{duration}:{detail["t"]}'.encode()).hexdigest()[:32]
                result.append({'id':ident,'start':start/1000,'end':(start+duration)/1000,
                    'duration':duration/1000,'wire_start':wire_start,'rtype':detail['t']})
        result.sort(key=lambda item:item['start'])
        with self.lock:
            self.cache[day]=(time.monotonic(),result)
            while len(self.cache)>8:self.cache.pop(next(iter(self.cache)))
        return result

    def replay(self, segment, offset=0, duration=None, on_info=None):
        delivered=False
        for attempt in range(2):
            try:
                for item in self._replay_once(segment,offset,duration,on_info):
                    delivered=True
                    yield item
                return
            except SDSessionExpired as exc:
                self.invalidate_session(exc.sid,exc.key)
                if attempt or delivered:raise

    def _replay_once(self, segment, offset=0, duration=None, on_info=None):
        """Yield original timestamped frames; close only this download channel."""
        if not self.io.acquire(timeout=2):
            raise ValueError('SD-карта занята чтением')
        try:
            with self.channel(5) as (sock,sid,key):
                def send(params):sock.sendall(hsc._iotc_request(REPLAY,params,sid,key))
                send({'sts':segment['wire_start'],'pts':segment['wire_start']+int(offset*1000)+1,'time_id':0,
                    'frames':100,'speed':10,'mode':2,'video':1,'audio':1,'rtype':segment['rtype'],'vsspec':1})
                count=0
                last_media=time.monotonic()
                first=None
                duration=duration if duration is not None else segment['duration']-offset
                deadline=time.monotonic()+max(60,min(660,duration*2+30))
                end_timestamp=segment['wire_start']+(offset+duration)*1000
                while time.monotonic()<deadline:
                    if not select.select([sock],[],[],1)[0]:
                        if time.monotonic()-last_media>20:raise ValueError('SD-карта не передавала медиаданные более 20 секунд')
                        continue
                    command,secure,rsid,payload=hsc._recv_iotc(sock)
                    if command in (0x38030818,0x38030822):
                        message=hsc._decrypt_json(payload,secure,key)
                        code=(message.get('result') or {}).get('code')
                        if code==1104:raise SDSessionExpired(sid,key)
                        if code not in (None,1000):raise ValueError('Чтение SD отклонено: код '+str(code))
                        if message.get('method_id')==REPLAY_INFO:
                            params=message.get('params') or {}
                            if params.get('info_id')==1 and on_info:on_info(params.get('info') or {})
                            if params.get('info_id')==3:return
                            if params.get('info_id')==4:
                                send({'frames':100});count=0
                    elif command==0x38030820:
                        info,frame=hsc._decrypt_media(payload,secure,key)
                        if not frame:continue
                        last_media=time.monotonic();count+=1
                        # Native TFV3 counts video AND audio in its 100-frame window.
                        if count>=90:send({'frames':100});count=0
                        if info['type']!=4:
                            first=info['timestamp'] if first is None else first
                            if info['timestamp']>end_timestamp+1000:return
                        yield info,frame
                raise ValueError('Камера не завершила передачу SD-фрагмента вовремя')
        finally:self.io.release()
