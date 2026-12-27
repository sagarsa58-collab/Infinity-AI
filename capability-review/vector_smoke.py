"""Actual sqlite-vec trial, synthetic in-memory data only."""
import sqlite3
import sqlite_vec
import struct

db=sqlite3.connect(":memory:")
db.enable_load_extension(True)
try:
    sqlite_vec.load(db)
finally:
    db.enable_load_extension(False)
def vector(*v): return struct.pack("<"+"f"*len(v),*v)
db.execute("CREATE VIRTUAL TABLE memory USING vec0(embedding float[3])")
db.executemany("INSERT INTO memory(rowid, embedding) VALUES (?,?)",[(1,vector(1,0,0)),(2,vector(0,1,0)),(3,vector(0,0,1))])
q="SELECT rowid FROM memory WHERE embedding MATCH ? AND k = 2 ORDER BY distance"
assert db.execute(q,(vector(.9,.1,0),)).fetchall()==[(1,),(2,)]
db.execute("DELETE FROM memory WHERE rowid=1")
assert db.execute(q,(vector(.9,.1,0),)).fetchall()==[(2,),(3,)]
db.close()
print("sqlite-vec: nearest-neighbour ranking and deletion passed on synthetic in-memory vectors; Android and encryption not tested")
