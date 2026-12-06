package main

import (
 "path/filepath"
 "testing"

 bolt "go.etcd.io/bbolt"
)

func TestQueryPreservesReleaseAndMissingEvidence(t *testing.T) {
 db,err:=bolt.Open(filepath.Join(t.TempDir(),"fixture.db"),0600,nil)
 if err!=nil { t.Fatal(err) }
 defer db.Close()
 err=db.Update(func(tx *bolt.Tx) error {
  for _, release:=range []string{"Debian 13","Debian 14"} {
   root,e:=tx.CreateBucket([]byte(release));if e!=nil{return e}
   pkg,e:=root.CreateBucket([]byte("curl"));if e!=nil{return e}
   fixed:="";if release=="Debian 14"{fixed="8.21.0-1"}
   if e=pkg.Put([]byte("CVE-2099-0001"),[]byte(`{"FixedVersion":"`+fixed+`"}`));e!=nil{return e}
  }
  return nil
 })
 if err!=nil { t.Fatal(err) }
 err=db.View(func(tx *bolt.Tx)error{
  cov,records,e:=query(tx,[]string{"curl","unknown-package"})
  if e!=nil{return e}
  if len(cov)!=4||len(records)!=2{t.Fatalf("coverage=%+v records=%+v",cov,records)}
  if records[0].Bucket==records[1].Bucket{t.Fatal("release evidence merged")}
  if cov[1].PackagePresent||cov[3].PackagePresent{t.Fatal("missing package reported present")}
  return nil
 })
 if err!=nil {t.Fatal(err)}
}


func TestQueryUbuntuDoesNotMixDebianOrESM(t *testing.T) {
 db,err:=bolt.Open(filepath.Join(t.TempDir(),"fixture.db"),0600,nil)
 if err!=nil {t.Fatal(err)}
 defer db.Close()
 err=db.Update(func(tx *bolt.Tx) error {
  for _, release:=range []string{"Debian 13","Ubuntu 24.04","Ubuntu 26.04","Ubuntu 24.04-ESM"} {
   root,e:=tx.CreateBucket([]byte(release));if e!=nil{return e}
   pkg,e:=root.CreateBucket([]byte("openssl"));if e!=nil{return e}
   if e=pkg.Put([]byte("CVE-2099-0001"),[]byte(`{"FixedVersion":"3.0.2-1"}`));e!=nil{return e}
  }
  return nil
 })
 if err!=nil {t.Fatal(err)}
 err=db.View(func(tx *bolt.Tx)error{
  cov,records,e:=queryFamily(tx,[]string{"openssl","absent"},"ubuntu")
  if e!=nil{return e}
  if len(cov)!=4||len(records)!=2{t.Fatalf("coverage=%+v records=%+v",cov,records)}
  for _,r:=range records{if r.Bucket!="Ubuntu 24.04" && r.Bucket!="Ubuntu 26.04"{t.Fatal("wrong namespace",r)}}
  if _,_,e=queryFamily(tx,[]string{"openssl"},"unknown");e==nil{t.Fatal("unsupported family accepted")}
  return nil
 })
 if err!=nil{t.Fatal(err)}
}


func TestAlpineNamespaceExcludesEdgeAndOtherDistributions(t *testing.T) {
 db,err:=bolt.Open(filepath.Join(t.TempDir(),"fixture.db"),0600,nil)
 if err!=nil {t.Fatal(err)}
 defer db.Close()
 err=db.Update(func(tx *bolt.Tx) error {
  for _, release:=range []string{"Alpine 3.22","Alpine 3.23","Alpine edge","Ubuntu 24.04"} {
   root,e:=tx.CreateBucket([]byte(release));if e!=nil{return e}
   pkg,e:=root.CreateBucket([]byte("openssl"));if e!=nil{return e}
   if e=pkg.Put([]byte("CVE-2099-0001"),[]byte(`{"FixedVersion":"3.0.2-r10"}`));e!=nil{return e}
  }
  return nil
 })
 if err!=nil {t.Fatal(err)}
 err=db.View(func(tx *bolt.Tx)error{
  cov,records,e:=queryFamily(tx,[]string{"openssl","missing"},"alpine")
  if e!=nil{return e}
  if len(cov)!=4||len(records)!=2{t.Fatalf("coverage=%+v records=%+v",cov,records)}
  for _,r:=range records{if r.Bucket!="Alpine 3.22" && r.Bucket!="Alpine 3.23"{t.Fatal("wrong namespace",r)}}
  return nil
 })
 if err!=nil{t.Fatal(err)}
}
