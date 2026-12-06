package main

import (
 "path/filepath"
 "testing"
 bolt "go.etcd.io/bbolt"
)

func TestRedHatCPEMaps(t *testing.T) {
 db,err:=bolt.Open(filepath.Join(t.TempDir(),"fixture.db"),0600,nil)
 if err!=nil {t.Fatal(err)}
 defer db.Close()
 err=db.Update(func(tx *bolt.Tx)error{
  root,e:=tx.CreateBucket([]byte("Red Hat CPE"));if e!=nil{return e}
  repos,e:=root.CreateBucket([]byte("repository"));if e!=nil{return e}
  nvrs,e:=root.CreateBucket([]byte("nvr"));if e!=nil{return e}
  cpes,e:=root.CreateBucket([]byte("cpe"));if e!=nil{return e}
  if e=cpes.Put([]byte("1"),[]byte(`"cpe:/a:redhat:enterprise_linux:9"`));e!=nil{return e}
  if e=repos.Put([]byte("repo9"),[]byte("[1]"));e!=nil{return e}
  if e=nvrs.Put([]byte("pkg-1-1.x86_64"),[]byte("[1]"));e!=nil{return e}
  return repos.Put([]byte("bad"),[]byte("[99]"))
 })
 if err!=nil{t.Fatal(err)}
 err=db.View(func(tx *bolt.Tx)error{
  rows,e:=redHatMappings(tx,[]string{"repo9","missing"},[]string{"pkg-1-1.x86_64"})
  if e!=nil{return e}
  if len(rows)!=3||!rows[0].Present||rows[1].Present||!rows[2].Present||rows[0].Indices[0]!=1 {t.Fatalf("unexpected maps: %+v",rows)}
  if _,e=redHatMappings(tx,[]string{"bad"},nil);e==nil{t.Fatal("dangling CPE accepted")}
  return nil
 })
 if err!=nil{t.Fatal(err)}
 if _,err=contextKeys("ok,--bad");err==nil{t.Fatal("invalid context key accepted")}
}
