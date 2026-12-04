import itertools,json
from emulator.tests.test_power_queue import lab,block
from emulator.storage.power_queue import PowerPolicy,DriveState
from emulator.storage.scheduler import QueueRejected
from emulator.storage.scsi import GOOD
from emulator.storage.media import ZERO
def require(ok,msg):
    if not ok: raise AssertionError(msg)
def check():
    out={"completed_before_detach":[],"wake_interrupted":[]}
    for mapping,lun,fua,loss in itertools.product(((0,1),(1,0)),(0,1),(False,True),(False,True)):
        q=lab(mapping,(PowerPolicy(),PowerPolicy()));peer=1-lun
        t=q.submit(1,lun,"write",lba=5,count=1,data=block(71),fua=fua)
        p=q.submit(2,peer,"write",lba=5,count=1,data=block(72),fua=True)
        q.advance()
        require(set(q.ready())=={t,p},"completion before detach")
        q.disconnect(lun,power_loss=loss);q.reconnect(lun,power_on=loss)
        before=q.snapshot()
        try:q.submit(1,lun,"read",lba=5,count=1)
        except QueueRejected:pass
        else:raise AssertionError("old ticket no longer owns tag")
        require(q.snapshot()==before,"rejection mutated state")
        r=q.take(t);require(r.status==GOOD,"pre-detach completion status changed")
        require(q.take(p).status==GOOD,"peer completion changed")
        require(q.media[lun].read(5)==(ZERO if loss and not fua else block(71)),"data durability")
        require(q.media[peer].read(5)==block(72),"peer corruption")
        out["completed_before_detach"].append(dict(mapping=mapping,lun=lun,fua=fua,loss=loss,prior_completion_good=True,data_retained=not loss or fua))
    for mapping,lun,loss in itertools.product(((0,1),(1,0)),(0,1),(False,True)):
        q=lab(mapping,(PowerPolicy(None,4),PowerPolicy(None,4)));peer=1-lun
        t=q.submit(1,lun,"write",lba=5,count=1,data=block(71))
        q.advance();require(q.take(t).status==GOOD,"write")
        require(q.stop(lun),"flush before standby")
        q.wake(lun);q.advance(1)
        require(q.drives[lun]==DriveState("waking",wake=3),"wake delay")
        q.disconnect(lun,power_loss=loss)
        q.advance(5);require(q.drives[lun].phase=="disconnected","woke detached drive")
        q.reconnect(lun,power_on=loss)
        require(q.drives[lun]==DriveState(),"reconnect phase")
        require(q.media[lun].read(5)==block(71),"committed lost")
        require(q.media[peer].read(5)==ZERO,"peer corruption")
        out["wake_interrupted"].append(dict(mapping=mapping,lun=lun,loss=loss,reconnect="active",data_retained=True))
    return out
if __name__=="__main__":print(json.dumps(check(),sort_keys=True,separators=(",",":")))
