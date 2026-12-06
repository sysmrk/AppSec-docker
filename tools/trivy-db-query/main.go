// Experimental evidence extractor, not a vulnerability scanner or verdict engine.
package main

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "sort"
 "strings"
 "time"

 bolt "go.etcd.io/bbolt"
)

type match struct {
 Bucket string `json:"bucket"`
 SourcePackage string `json:"source_package"`
 AdvisoryID string `json:"advisory_id"`
 Raw json.RawMessage `json:"raw_advisory"`
}
type coverage struct {
 Bucket string `json:"bucket"`
 SourcePackage string `json:"source_package"`
 PackagePresent bool `json:"package_present"`
 Records int `json:"records"`
}
type report struct {
 Schema int `json:"db_schema"`
 SHA256 string `json:"db_sha256"`
 Coverage []coverage `json:"coverage"`
 Records []match `json:"records"`
 Verdict string `json:"verdict"`
 RedHatMappings []redHatMapping `json:"redhat_mappings,omitempty"`
}

var debianBucket = regexp.MustCompile(`(?i)^debian [0-9]+$`)
var ubuntuBucket = regexp.MustCompile(`(?i)^ubuntu [0-9]+\.[0-9]+$`)
var alpineBucket = regexp.MustCompile("(?i)^alpine [0-9]+\\.[0-9]+$")
var alpinePackage = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}$")
var almaBucket = regexp.MustCompile("(?i)^alma(?:linux| linux)? [0-9]+$")
var rockyBucket = regexp.MustCompile("(?i)^rocky(?:linux| linux)? [0-9]+$")
var oracleBucket = regexp.MustCompile("(?i)^oracle linux [0-9]+$")
var redhatBucket = regexp.MustCompile("^Red Hat$")
var rpmPackage = regexp.MustCompile("^(?:[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}:[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}::)?[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}$")
var packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)

func query(tx *bolt.Tx, packages []string) ([]coverage, []match, error) {
 return queryFamily(tx,packages,"debian")
}

func queryFamily(tx *bolt.Tx, packages []string, family string) ([]coverage, []match, error) {
 var matcher *regexp.Regexp
 switch family {
 case "debian": matcher=debianBucket
 case "ubuntu": matcher=ubuntuBucket
 case "alpine": matcher=alpineBucket
 case "alma": matcher=almaBucket
 case "rocky": matcher=rockyBucket
 case "oracle": matcher=oracleBucket
 case "redhat": matcher=redhatBucket
 default: return nil,nil,fmt.Errorf("unsupported distribution %q",family)
 }
 cov := []coverage{}
 records := []match{}
 err := tx.ForEach(func(name []byte, root *bolt.Bucket) error {
  if !matcher.Match(name) { return nil }
  for _, pkg := range packages {
   b := root.Bucket([]byte(pkg))
   c := coverage{Bucket:string(name),SourcePackage:pkg,PackagePresent:b!=nil}
   if b != nil {
    err := b.ForEach(func(key, value []byte) error {
     if value == nil { return fmt.Errorf("unexpected nested advisory bucket in %s/%s",name,pkg) }
     if !json.Valid(value) { return fmt.Errorf("invalid advisory JSON in %s/%s/%s",name,pkg,key) }
     records = append(records,match{string(name),pkg,string(key),append(json.RawMessage(nil),value...)})
     c.Records++
     return nil
    })
    if err != nil { return err }
   }
   cov = append(cov,c)
  }
  return nil
 })
 if err != nil { return nil,nil,err }
 if len(cov)==0 { return nil,nil,fmt.Errorf("no supported release buckets; unknown DB layout or coverage") }
 return cov,records,nil
}

func run() error {
 path := flag.String("db","","path to frozen trivy.db snapshot (not live cache)")
 pkgs := flag.String("packages","","comma-separated source package names")
 family := flag.String("family","debian","advisory namespace: debian, ubuntu, alpine, alma or rocky")
 repos := flag.String("repositories","","Red Hat content set names (comma separated)")
 nvrs := flag.String("nvrs","","Red Hat build NVR with architecture (comma separated)")
 flag.Parse()
 if *family!="redhat" && (*repos!="" || *nvrs!="") {return fmt.Errorf("context flags require redhat family")}
 repoKeys,err:=contextKeys(*repos);if err!=nil{return err}
 nvrKeys,err:=contextKeys(*nvrs);if err!=nil{return err}
 if *family=="redhat" && len(repoKeys)+len(nvrKeys)==0 {return fmt.Errorf("Red Hat CPE context required")}
 if *path=="" || *pkgs=="" || flag.NArg()!=0 { return fmt.Errorf("provide --db and --packages") }
 seen := map[string]bool{}
 packages := []string{}
 for _, p := range strings.Split(*pkgs,",") {
  p = strings.TrimSpace(p)
  valid := packageName.MatchString(p)
  switch *family { case "alpine": valid=alpinePackage.MatchString(p); case "alma","rocky","redhat": valid=rpmPackage.MatchString(p); case "oracle": valid=alpinePackage.MatchString(p) }
  if !valid { return fmt.Errorf("invalid source package: %q",p) }
  if !seen[p] { seen[p]=true; packages=append(packages,p) }
 }
 sort.Strings(packages)
 var meta struct { Version int `json:"Version"` }
 metadata,err:=os.ReadFile(filepath.Join(filepath.Dir(*path),"metadata.json"))
 if err!=nil { return fmt.Errorf("snapshot metadata: %w",err) }
 if err=json.Unmarshal(metadata,&meta);err!=nil { return err }
 if meta.Version!=2 { return fmt.Errorf("unsupported Trivy DB schema %d",meta.Version) }
 db,err:=bolt.Open(*path,0400,&bolt.Options{ReadOnly:true,Timeout:5*time.Second})
 if err!=nil { return err }
 defer db.Close()
 f,err:=os.Open(*path)
 if err!=nil { return err }
 defer f.Close()
 h:=sha256.New()
 if _,err=io.Copy(h,f);err!=nil { return err }
 result:=report{Schema:meta.Version,SHA256:hex.EncodeToString(h.Sum(nil)),Verdict:"evidence_only"}
 err=db.View(func(tx *bolt.Tx) error {
  var e error
  result.Coverage,result.Records,e=queryFamily(tx,packages,*family)
  if e!=nil{return e}
  if *family=="redhat" {result.RedHatMappings,e=redHatMappings(tx,repoKeys,nvrKeys)}
  return e
 })
 if err!=nil { return err }
 enc:=json.NewEncoder(os.Stdout)
 enc.SetIndent("","  ")
 return enc.Encode(result)
}
func main() {
 if err:=run();err!=nil { fmt.Fprintln(os.Stderr,err);os.Exit(1) }
}
